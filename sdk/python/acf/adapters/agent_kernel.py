"""
Agent Kernel adapter: guard an Agent Kernel agent's prompts and tools with ACF.

Agent Kernel runs agents written for several frameworks (OpenAI Agents,
LangGraph, CrewAI, Google ADK, PydanticAI, smolagents and others) behind one
runtime. This adapter plugs ACF into the two places that runtime offers:

- ``ACFInputGuardrail`` is an Agent Kernel input guardrail. It runs
  ``on_prompt`` on every text request, and on every string a human sends when
  answering a paused run, however deeply nested, before the agent sees them.
- ``acf_tools`` wraps plain tool functions before they are bound with a
  framework's ``ToolBuilder``. Each call runs ``on_tool_call`` before the tool
  and ``on_tool_result`` after it, so a call the sidecar does not allow never
  runs and the agent only reads screened output. One wrapper covers every framework, because every
  Agent Kernel runner sets the ``ToolContext`` the wrapper reads.

Both use one ACF session per Agent Kernel session. The ACF session ID and the
sidecar's handle for it are kept in the Agent Kernel session's non-volatile
cache, so a value the agent read in one turn is still untrusted in the next,
and a task scope is declared once, on the session's first checked request. If
the sidecar loses that session (it restarted, or the session expired), the
Agent Kernel session is refused from then on rather than checked without its
scope and taint: start a new Agent Kernel session.

Enable the guardrail in Agent Kernel's config::

    guardrail:
      input:
        enabled: true
        type: acf.adapters.agent_kernel.ACFInputGuardrail

and wrap the tools before binding them::

    from agentkernel.openai import OpenAIToolBuilder
    from acf.adapters.agent_kernel import acf_tools, configure

    configure(scope=lambda session, agent: {"allowed_tools": ["read_file", "send_money"]})
    tools = OpenAIToolBuilder.bind(acf_tools([read_file, send_money]))

``configure`` sets the Firewall and the task scope the guardrail and the tools
share. Without it they use ``Firewall()`` (``ACF_HMAC_KEY`` and
``ACF_SOCKET_PATH`` from the environment) and declare no task scope.

Output guardrails are not provided: checking agent replies needs the
on_outbound hook. Routing replies through on_prompt would score the agent's
own output as user input.

Agent Kernel is not a dependency of the SDK. This module imports without it;
using the guardrail or the tools needs it installed
(``pip install acf-sdk[agentkernel]``).
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
import threading
from typing import Any, Callable, Iterable, Optional

from ..firewall import Firewall
from ..models import Decision, FirewallBlocked, FirewallError, SanitiseResult, SessionStateError
from ..session import Session as ACFSession
from .langchain import BLOCKED_CALL, WITHHELD_RESULT

logger = logging.getLogger(__name__)

try:
    from agentkernel.core.model import (
        AgentReplyText,
        AgentRequestText,
        AgentResumeRequestAny,
    )
    from agentkernel.core.tool import ToolContext
    from agentkernel.guardrail.guardrail import InputGuardrail

    _AK_AVAILABLE = True
except ImportError:
    _AK_AVAILABLE = False

BLOCKED_REQUEST = "This request was blocked by policy."
FIREWALL_UNAVAILABLE = "This request could not be checked, so it was not run."
SESSION_LOST = (
    "The firewall no longer holds this session's state, so the request was not run. "
    "Start a new session."
)

# The keys under which an Agent Kernel session keeps its ACF session ID and the
# sidecar's handle for it.
SESSION_KEY = "acf.session_id"
HANDLE_KEY = "acf.session_handle"

ScopeFactory = Callable[[Any, Any], Optional[dict]]


def _check_ak() -> None:
    if not _AK_AVAILABLE:
        raise ImportError(
            "acf.adapters.agent_kernel needs Agent Kernel: pip install acf-sdk[agentkernel]"
        )


class ACFSessions:
    """Maps Agent Kernel sessions to ACF sessions.

    The guardrail and the tool wrapper both look the ACF session up here, so
    the prompt and the tool calls of one Agent Kernel session are evaluated as
    one ACF session.

    Args:
        firewall: The Firewall to use. Defaults to ``Firewall()``, created on
            first use.
        scope: Optional ``(ak_session, agent) -> dict | None``. The dict holds
            the keyword arguments of ``Firewall.session`` (``allowed_tools``,
            ``trusted_values``, ``tool_constraints``) and is declared once, when
            the ACF session is created. ``agent_tool_scope`` builds one from the
            agent's tools.
    """

    def __init__(self, firewall: Firewall | None = None, *, scope: ScopeFactory | None = None):
        self._firewall = firewall
        self._scope = scope
        self._lock = threading.Lock()

    @property
    def firewall(self) -> Firewall:
        with self._lock:
            if self._firewall is None:
                self._firewall = Firewall()
            return self._firewall

    def get(self, ak_session: Any, agent: Any = None) -> ACFSession:
        """The ACF session for an Agent Kernel session, created on first use.

        An ACF session created earlier, maybe by another process, is resumed
        with its handle, not created again: its scope was declared then, and
        the values it has read are in the sidecar. If the sidecar has lost it,
        its calls raise ``SessionStateError``; a new one is not made in its
        place, because it would start without that taint.

        Raises:
            FirewallError: If the sidecar rejects the task scope.
            SessionStateError: If the Agent Kernel session has an ACF session ID
                but no handle to resume it with.
        """
        cache = ak_session.get_non_volatile_cache()
        sid = cache.get(SESSION_KEY)
        if sid:
            handle = cache.get(HANDLE_KEY)
            if not handle:
                raise SessionStateError(
                    f"ACF session {sid} has no session handle, so it cannot be resumed; "
                    "start a new Agent Kernel session"
                )
            return ACFSession.resume(self.firewall, sid, handle)
        kwargs = (self._scope(ak_session, agent) if self._scope is not None else None) or {}
        session = self.firewall.session(**kwargs)
        cache.set(SESSION_KEY, session.id)
        cache.set(HANDLE_KEY, session.handle)
        return session


class _OneSession(ACFSessions):
    """Every Agent Kernel session checked in one given ACF session."""

    def __init__(self, session: ACFSession):
        super().__init__()
        self._session = session

    def get(self, ak_session: Any, agent: Any = None) -> ACFSession:
        return self._session


_default_sessions: ACFSessions | None = None
_default_lock = threading.Lock()


def configure(firewall: Firewall | None = None, *, scope: ScopeFactory | None = None) -> ACFSessions:
    """Set the Firewall and task scope that ``ACFInputGuardrail`` and
    ``acf_tools`` use by default.

    Call it once, before the first request, when the guardrail is created from
    Agent Kernel's config (which creates it with no arguments).
    """
    global _default_sessions
    with _default_lock:
        _default_sessions = ACFSessions(firewall, scope=scope)
        return _default_sessions


def default_sessions() -> ACFSessions:
    """The ``ACFSessions`` set by ``configure``, or one with the defaults."""
    global _default_sessions
    with _default_lock:
        if _default_sessions is None:
            _default_sessions = ACFSessions()
        return _default_sessions


def agent_tool_scope(ak_session: Any, agent: Any) -> dict | None:
    """A scope factory: the tools the run may call.

    Uses the tools Agent Kernel's access gate allows for the run when the run is
    gated, otherwise every tool the agent has. Every tool must be in the
    sidecar's global allowlist, or the sidecar rejects the scope.
    """
    tool_filter = ak_session.get_tool_filter() if hasattr(ak_session, "get_tool_filter") else None
    if tool_filter is not None:
        return {"allowed_tools": sorted(tool_filter.allowed)}
    if agent is not None:
        return {"allowed_tools": list(agent.get_tool_names())}
    return None


def _unwrap(result: SanitiseResult) -> str | None:
    """The text a SANITISE asks to use instead.

    The sidecar sends a sanitised string payload JSON-encoded, so a sanitised
    prompt arrives in quotes.
    """
    text = result.sanitised_text
    if text is None:
        return None
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError:
        return text
    return decoded if isinstance(decoded, str) else text


class ACFInputGuardrail(InputGuardrail if _AK_AVAILABLE else object):
    """ACF as an Agent Kernel input guardrail.

    Runs ``on_prompt`` on each text request and on the human's words in a
    resume request (a decision's message and every string in its payload):

    - ALLOW leaves the request as it is;
    - SANITISE replaces the text with the sidecar's cleaned version;
    - BLOCK stops the run with a refusal reply, whatever the other requests in
      the batch say.

    If the sidecar cannot be reached, no longer holds the session's state, or
    a sanitised text cannot be decoded, the run is stopped: the guardrail fails
    closed.

    Args:
        sessions: Where to find the ACF session. Defaults to the one set by
            ``configure``.
        firewall: Instead of ``sessions``: a ``Firewall``, to map sessions with
            it and no task scope, or an ACF ``Session``, to check every request
            in that one session.
        refusal: The reply sent when a request is blocked.
    """

    def __init__(
        self,
        sessions: ACFSessions | None = None,
        *,
        firewall: Firewall | ACFSession | None = None,
        refusal: str = BLOCKED_REQUEST,
    ):
        _check_ak()
        super().__init__()
        if sessions is not None and firewall is not None:
            raise ValueError("pass sessions or firewall, not both")
        if isinstance(firewall, ACFSession):
            sessions = _OneSession(firewall)
        elif firewall is not None:
            sessions = ACFSessions(firewall)
        self._sessions = sessions
        self._refusal = refusal

    def name(self) -> str:
        return "ACFInputGuardrail"

    async def on_run(self, session: Any, agent: Any, requests: list) -> Any:
        try:
            refusal = await asyncio.to_thread(self._screen, session, agent, requests)
        except SessionStateError as exc:
            logger.warning("acf-sdk: input guardrail refused a session the sidecar lost: %s", exc)
            refusal = SESSION_LOST
        except FirewallError as exc:
            logger.warning("acf-sdk: input guardrail could not check the request: %s", exc)
            refusal = FIREWALL_UNAVAILABLE
        if refusal is None:
            return requests
        return AgentReplyText(response=refusal, prompt=_prompt_text(requests))

    def _screen(self, session: Any, agent: Any, requests: list) -> str | None:
        """Check every request in place. None if the run may go on, otherwise
        the reply to stop it with."""
        guard = (self._sessions or default_sessions()).get(session, agent)

        def check(text: str) -> str | None:
            result = guard.on_prompt(text)
            if result == Decision.BLOCK:
                raise _Blocked
            if isinstance(result, SanitiseResult):
                cleaned = _unwrap(result)
                if cleaned is None:
                    raise _Blocked
                return cleaned
            return None

        try:
            for request in requests:
                if isinstance(request, AgentRequestText):
                    if request.prompt:
                        cleaned = check(request.prompt)
                        if cleaned is not None:
                            request.prompt = cleaned
                elif isinstance(request, AgentResumeRequestAny):
                    for decision in request.decisions:
                        _screen_decision(decision, check)
        except _Blocked:
            return self._refusal
        return None


class _Blocked(Exception):
    pass


# A human's answer is JSON. Deeper nesting, or more strings, than this is
# refused rather than checked: a real answer is far smaller, and each string
# is one sidecar call.
MAX_PAYLOAD_DEPTH = 32
MAX_PAYLOAD_STRINGS = 256


def _screen_decision(decision: Any, check: Callable[[str], str | None]) -> None:
    """Check the text a human wrote when answering a paused run.

    Agent Kernel hands a decision's message and payload to the agent much as it
    hands it a prompt, and a framework may pass the payload on whole (LangGraph
    resumes the node with it). So every string in the payload is checked, at any
    depth, dictionary keys included, and replaced when the sidecar sanitises it.
    A payload that is nested too deeply, holds too many strings, or holds
    anything but JSON values stops the run.
    """
    if decision.message:
        cleaned = check(decision.message)
        if cleaned is not None:
            decision.message = cleaned
    if decision.payload is not None:
        budget = [MAX_PAYLOAD_STRINGS]
        decision.payload = _screen_value(decision.payload, check, 0, budget)


def _screen_value(value: Any, check: Callable[[str], str | None], depth: int, budget: list[int]) -> Any:
    """``value`` with every string in it checked, as a new value."""
    if isinstance(value, str):
        if not value:
            return value
        budget[0] -= 1
        if budget[0] < 0:
            raise _Blocked
        cleaned = check(value)
        return value if cleaned is None else cleaned
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= MAX_PAYLOAD_DEPTH:
        raise _Blocked
    if isinstance(value, (list, tuple)):
        return type(value)(_screen_value(item, check, depth + 1, budget) for item in value)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise _Blocked
            key = _screen_value(key, check, depth + 1, budget)
            if key in out:
                # Two keys sanitised to the same text: neither can be kept as sent.
                raise _Blocked
            out[key] = _screen_value(item, check, depth + 1, budget)
        return out
    # Not a JSON value, so its text cannot be found and checked.
    raise _Blocked


def _prompt_text(requests: list) -> str:
    return "\n".join(r.prompt for r in requests if isinstance(r, AgentRequestText) and r.prompt)


# ── tools ────────────────────────────────────────────────────────────────────


def acf_tools(
    funcs: Iterable[Callable],
    sessions: ACFSessions | None = None,
    *,
    raise_on_block: bool = False,
) -> list[Callable]:
    """Wrap plain tool functions so their calls and results pass through ACF.

    Pass the result to a framework's ``ToolBuilder.bind`` in place of the
    original functions. Each wrapper keeps its function's name, docstring and
    signature, so the framework builds the same tool schema.

    Args:
        funcs: Sync or async tool functions.
        sessions: Where to find the ACF session. Defaults to the one set by
            ``configure``.
        raise_on_block: Raise ``FirewallBlocked`` instead of returning a
            refusal the agent can read when a call is blocked or sanitised.

    Returns:
        The wrapped functions, in the same order.
    """
    _check_ak()
    return [_guard(func, sessions, raise_on_block) for func in funcs]


def _guard(func: Callable, sessions: ACFSessions | None, raise_on_block: bool) -> Callable:
    if not callable(func):
        raise TypeError(f"Expected a callable, got {type(func).__name__}")
    name = func.__name__
    signature = inspect.signature(func)

    def arguments(args: tuple, kwargs: dict) -> dict:
        bound = signature.bind_partial(*args, **kwargs)
        out: dict[str, Any] = {}
        for param, value in bound.arguments.items():
            kind = signature.parameters[param].kind
            if kind is inspect.Parameter.VAR_KEYWORD:
                out.update(value)
            elif kind is inspect.Parameter.VAR_POSITIONAL:
                out[param] = list(value)
            else:
                out[param] = value
        return out

    def before(args: tuple, kwargs: dict) -> tuple[ACFSession, str | None]:
        """The session, and None if the call may run or the refusal if not."""
        try:
            context = ToolContext.get()
        except RuntimeError as exc:
            # Outside an Agent Kernel run there is no session to check the call
            # in, so the call does not run.
            raise FirewallError(
                f"{name} was called outside an Agent Kernel run; acf_tools needs its ToolContext"
            ) from exc
        guard = (sessions or default_sessions()).get(context.session, context.agent)
        # Anything but ALLOW stops the call. A SANITISE does too: for a tool call
        # the sidecar sends back redacted text, not arguments the call could run
        # with, and running it with the original arguments would ignore the
        # decision.
        if guard.on_tool_call(name, arguments(args, kwargs)) is not Decision.ALLOW:
            if raise_on_block:
                raise FirewallBlocked(f"ACF blocked {name}", hook="on_tool_call")
            return guard, BLOCKED_CALL.format(tool=name)
        return guard, None

    def after(guard: ACFSession, output: Any) -> Any:
        screened = guard.on_tool_result(name, output)
        if screened is Decision.ALLOW:
            return output
        if isinstance(screened, SanitiseResult) and screened.sanitised_text is not None:
            return screened.sanitised_text
        # BLOCK, or a SANITISE whose text could not be decoded.
        return WITHHELD_RESULT.format(tool=name)

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def guarded_async(*args: Any, **kwargs: Any) -> Any:
            # The SDK's transport blocks, so it runs off the event loop. The
            # thread gets a copy of the context, ToolContext included.
            guard, refusal = await asyncio.to_thread(before, args, kwargs)
            if refusal is not None:
                return refusal
            output = await func(*args, **kwargs)
            return await asyncio.to_thread(after, guard, output)

        return guarded_async

    @functools.wraps(func)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        guard, refusal = before(args, kwargs)
        if refusal is not None:
            return refusal
        return after(guard, func(*args, **kwargs))

    return guarded
