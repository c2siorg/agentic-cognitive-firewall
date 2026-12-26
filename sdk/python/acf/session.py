"""
Session — hook calls the sidecar treats as one agent run.

Inside a session the sidecar remembers earlier calls, so a policy can decide
on more than the single request in front of it. The state lives in the
sidecar, keyed by the session ID; the SDK only carries the ID on each call
and cannot read or write the state.

Create one with ``Firewall.session()`` and use its hook methods in place of
the Firewall's. It is also a context manager, for readable scoping::

    with firewall.session() as s:
        s.on_prompt(user_msg)
        results = s.on_context(docs)
        s.on_tool_call("send_email", {"to": "..."})

The sidecar drops a session's state after a period with no calls (30 minutes
by default), so there is nothing to close.
"""
from __future__ import annotations

import re
import secrets
from typing import TYPE_CHECKING, Any

from .models import ChunkResult, Decision, FirewallBlocked, FirewallError, SanitiseResult

if TYPE_CHECKING:
    from .firewall import Firewall

# Same rule as the sidecar's session stage, so a bad ID fails here, early,
# rather than as a BLOCK on the first call.
_SESSION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class Session:
    """A sequence of hook calls the sidecar evaluates as one agent session.

    Args:
        firewall:   The Firewall whose transport and scanner the session uses.
        session_id: The session's ID. Defaults to a random 128-bit hex string.
        allowed_tools, trusted_values, tool_constraints:
                    The task scope, declared to the sidecar when the session is
                    created. See Firewall.session.

    Attributes:
        id:     The session ID.
        scope:  The declared task scope, or None if none was declared.
        parent: For a session made by ``subagent``, the delegating session's
                ID; otherwise None.

    Raises:
        FirewallError: If session_id is not 1-128 characters from
                       A-Z a-z 0-9 . _ : -, or the task scope is incomplete
                       or rejected by the sidecar.
    """

    def __init__(
        self,
        firewall: "Firewall",
        session_id: str | None = None,
        *,
        allowed_tools: list[str] | None = None,
        trusted_values: list[str] | None = None,
        tool_constraints: dict[str, dict[str, dict[str, Any]]] | None = None,
    ) -> None:
        sid = secrets.token_hex(16) if session_id is None else session_id
        if not isinstance(sid, str) or not _SESSION_ID.match(sid):
            raise FirewallError(
                "session_id must be 1-128 characters from A-Z a-z 0-9 . _ : -"
            )
        self._firewall = firewall
        self.id = sid
        self.scope: dict[str, Any] | None = None
        self.parent: str | None = None

        if allowed_tools is None:
            if trusted_values is not None or tool_constraints is not None:
                raise FirewallError(
                    "trusted_values and tool_constraints need allowed_tools: "
                    "a task scope starts from the tools it allows"
                )
            return

        scope: dict[str, Any] = {"allowed_tools": list(allowed_tools)}
        if trusted_values is not None:
            scope["trusted_values"] = list(trusted_values)
        if tool_constraints is not None:
            scope["tool_constraints"] = tool_constraints
        result = firewall._on_task(scope, session_id=sid)
        decision = getattr(result, "decision", result)
        if decision is not Decision.ALLOW:
            # Fail loudly: an agent must never run believing it is scoped
            # when the sidecar did not accept the scope.
            raise FirewallError(
                f"the sidecar rejected the task scope ({decision.name}); check that every "
                "allowed tool is in its global allowlist and the constraints are well formed"
            )
        self.scope = scope

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def __repr__(self) -> str:
        return f"Session(id={self.id!r})"

    def subagent(
        self,
        agent: str,
        task: str,
        *,
        allowed_tools: list[str] | None = None,
        tool_constraints: dict[str, dict[str, dict[str, Any]]] | None = None,
        session_id: str | None = None,
    ) -> "Session":
        """Hand a task to a sub-agent, and return the session it runs in.

        The sidecar checks the delegation (on_subagent) and, if it allows it,
        creates the child session from this one: the child knows every value
        this session read in untrusted content and every value the user or
        developer vouched for, so the provenance rule holds inside the
        sub-agent. A value that first appears in ``task`` is untrusted in the
        child, since whoever wrote the task (usually the model) is not the
        user. Give the sub-agent's hook calls to the returned session::

            child = session.subagent("payments", task, allowed_tools=["send_money"])
            child.on_prompt(task)          # vouches for nothing in a child
            child.on_tool_call("send_money", {...})
            session.on_tool_result("payments", reply)   # the reply, back in the parent

        allowed_tools narrows the child's tools within this session's scope;
        with None the child gets this session's scope. tool_constraints adds
        argument bounds, but not on an argument this session already bounds,
        which the child keeps. The child cannot declare a scope of its own, and
        cannot be given trusted values.

        Args:
            agent:      The sub-agent's name, checked against the sidecar's
                        subagent_allowlist.
            task:       The text the sub-agent is given.
            session_id: The child session's ID. Defaults to a random one.

        Raises:
            FirewallBlocked: If the sidecar blocks the delegation; do not run
                             the sub-agent.
            FirewallError:   If an argument is malformed.
        """
        if not isinstance(agent, str) or not agent:
            raise FirewallError("agent must be a non-empty string")
        if not isinstance(task, str):
            raise FirewallError("task must be a string")
        child_id = secrets.token_hex(16) if session_id is None else session_id
        if not isinstance(child_id, str) or not _SESSION_ID.match(child_id):
            raise FirewallError(
                "session_id must be 1-128 characters from A-Z a-z 0-9 . _ : -"
            )
        delegation: dict[str, Any] = {"agent": agent, "task": task, "child_session_id": child_id}
        if allowed_tools is not None:
            scope: dict[str, Any] = {"allowed_tools": list(allowed_tools)}
            if tool_constraints is not None:
                scope["tool_constraints"] = tool_constraints
            delegation["scope"] = scope
        elif tool_constraints is not None:
            raise FirewallError("tool_constraints need allowed_tools")
        result = self._firewall._on_subagent(delegation, session_id=self.id)
        if getattr(result, "decision", result) is not Decision.ALLOW:
            raise FirewallBlocked(f"ACF blocked the delegation to {agent}", hook="on_subagent")
        child = Session(self._firewall, child_id)
        child.parent = self.id
        if "scope" in delegation:
            child.scope = delegation["scope"]
        else:
            child.scope = self.scope
        return child

    def on_prompt(self, text: str) -> Decision | SanitiseResult:
        """Evaluate a user prompt in this session. See Firewall.on_prompt."""
        return self._firewall._on_prompt(text, session_id=self.id)

    def on_context(self, chunks: list[str]) -> list[ChunkResult]:
        """Evaluate retrieved chunks in this session. See Firewall.on_context."""
        return self._firewall._on_context(chunks, session_id=self.id)

    def on_tool_call(self, name: str, params: dict[str, Any]) -> Decision | SanitiseResult:
        """Evaluate a tool call in this session. See Firewall.on_tool_call."""
        return self._firewall._on_tool_call(name, params, session_id=self.id)

    def on_memory(self, key: str, value: str, op: str = "write") -> Decision | SanitiseResult:
        """Evaluate a memory read or write in this session. See Firewall.on_memory."""
        return self._firewall._on_memory(key, value, op, session_id=self.id)

    def on_tool_result(self, tool: str, result: Any) -> Decision | SanitiseResult:
        """Evaluate a tool's output in this session. See Firewall.on_tool_result."""
        return self._firewall._on_tool_result(tool, result, session_id=self.id)
