"""
MCP adapter: put ACF between an agent and its MCP servers.

Two ways to use it.

**In the agent process**, ``guard_client`` wraps an MCP client so every tool
call and result passes through the firewall, like ``guard_tools`` does for
LangChain:

- before a tool runs, ``on_tool_call`` decides whether it may; a blocked call
  never reaches the server, and the agent gets an error result it can read;
- after it runs, ``on_tool_result`` screens what the server returned before
  the agent reads it.

::

    from mcp import Client, StdioServerParameters
    from acf import Firewall
    from acf.adapters.mcp import guard_client

    fw = Firewall()
    with fw.session(allowed_tools=["fetch_page", "send_email"]) as session:
        async with Client(StdioServerParameters(command="web-server")) as client:
            web = guard_client(client, session)
            result = await web.call_tool("fetch_page", {"url": url})

**As a proxy**, ``python -m acf.adapters.mcp CONFIG`` is an MCP server that
fronts one or more upstream MCP servers in a single ACF session. The agent
connects to the proxy instead of the servers. The proxy holds the HMAC key and
the upstream connections, so the agent's code needs neither, and cannot reach
those tools without passing the checks. CONFIG is JSON::

    {
      "mcpServers": {
        "web":  {"command": "python", "args": ["servers.py", "web"]},
        "mail": {"command": "python", "args": ["servers.py", "mail"], "env": {"SMTP_TOKEN": "..."}}
      },
      "acf": {"allowed_tools": ["fetch_page", "send_email"], "trusted_values": ["bob@example.com"]}
    }

``acf`` takes the arguments of ``Firewall.session``. One proxy process is one
ACF session, so values read from one server's output are tracked into calls on
another, which is what the provenance rule needs.

Results are screened as text. Text blocks, the text of embedded resources and
the URI of resource links are screened together, in one ``on_tool_result``;
``structured_content`` is screened separately and dropped unless allowed, so
the agent cannot read an unscreened copy of a sanitised result. Images, audio
and binary resources cannot be screened and are withheld unless
``allow_unscreened=True``.

The client wrapper screens ``read_resource`` and ``get_prompt`` results the
same way, under the names ``read_resource`` and ``get_prompt``: both return
text the server wrote for the agent to read.

The client wrapper works with any object with an async ``call_tool``; building
results and the proxy need the ``mcp`` package, version 2
(``pip install 'mcp>=2'``). This module imports without it.
"""
from __future__ import annotations

import asyncio
import json
import sys
from contextlib import AsyncExitStack
from typing import Any, Callable

from ..models import Decision, FirewallBlocked, FirewallError, SanitiseResult

BLOCKED_CALL = "Blocked by policy: {tool} may not run with these arguments."
WITHHELD_RESULT = "[The result of {tool} was withheld by policy.]"
UNSCREENED_CONTENT = "[{kind} content from {tool} was withheld: ACF screens text only.]"
UNAVAILABLE = "The firewall could not be reached, so {tool} was not run."

# The names resource and prompt text is screened under. on_tool_result checks
# them against trusted_tools like any tool name.
RESOURCE_SOURCE = "read_resource"
PROMPT_SOURCE = "get_prompt"


def _types():
    try:
        import mcp.types as types
    except ImportError as exc:  # pragma: no cover - exercised without mcp
        raise ImportError("acf.adapters.mcp needs the MCP SDK: pip install 'mcp>=2'") from exc
    return types


def _text(text: str):
    return _types().TextContent(type="text", text=text)


def _error_result(text: str):
    """A tool result the agent reads as a failed call."""
    return _types().CallToolResult(content=[_text(text)], isError=True)


def _dump(model: Any) -> Any:
    return model.model_dump(by_alias=True, exclude_none=True) if hasattr(model, "model_dump") else model


def _rebuild(result: Any, content: list, keep_structured: bool) -> Any:
    """A copy of result with new content, keeping its metadata and error flag."""
    data = _dump(result)
    data["content"] = [_dump(block) for block in content]
    if not keep_structured:
        data.pop("structuredContent", None)
    return type(result).model_validate(data)


def _admitted(decision: Any) -> bool:
    return decision == Decision.ALLOW and not isinstance(decision, SanitiseResult)


def screen_result(guard: Any, tool: str, result: Any, *, allow_unscreened: bool = False) -> Any:
    """Screen an MCP ``CallToolResult`` with ``on_tool_result``.

    Returns the result unchanged when the sidecar allows it, otherwise a copy
    whose text is the sanitised text, or a notice that it was withheld. The
    sidecar records the values in what it admits as untrusted, so a later call
    in the same session that sends data to one of them is blocked.
    """
    texts: list[str] = []
    others: dict[int, str] = {}  # position -> kind, for content ACF cannot screen
    first_text = None
    for i, block in enumerate(result.content or []):
        kind = getattr(block, "type", None)
        resource = getattr(block, "resource", None)
        if kind == "text":
            texts.append(block.text)
        elif kind == "resource" and isinstance(getattr(resource, "text", None), str):
            texts.append(resource.text)
        elif kind == "resource_link":
            texts.append(" ".join(str(v) for v in (block.uri, getattr(block, "description", None)) if v))
        else:
            others[i] = kind or "unknown"
            continue
        if first_text is None:
            first_text = i

    changed = False
    screened_text: list = []
    if texts:
        decision = guard.on_tool_result(tool, "\n".join(texts))
        if isinstance(decision, SanitiseResult):
            screened_text = [_text(decision.sanitised_text or "")]
            changed = True
        elif decision == Decision.BLOCK:
            screened_text = [_text(WITHHELD_RESULT.format(tool=tool))]
            changed = True

    structured = getattr(result, "structured_content", None)
    if structured is None:
        structured = getattr(result, "structuredContent", None)
    keep_structured = structured is not None and _admitted(guard.on_tool_result(tool, structured))
    changed = changed or (structured is not None and not keep_structured)

    if not changed and (allow_unscreened or not others):
        return result

    content: list = []
    for i, block in enumerate(result.content or []):
        if i in others:
            content.append(block if allow_unscreened else _text(UNSCREENED_CONTENT.format(kind=others[i], tool=tool)))
        elif not screened_text:
            content.append(block)
        elif i == first_text:
            content.extend(screened_text)
    return _rebuild(result, content, keep_structured)



def _screen_text(guard: Any, source: str, texts: list[str]) -> Any:
    """One on_tool_result over texts: None when admitted, else the replacement text."""
    if not texts:
        return None
    decision = guard.on_tool_result(source, "\n".join(texts))
    if isinstance(decision, SanitiseResult):
        return decision.sanitised_text or ""
    if decision == Decision.BLOCK:
        return WITHHELD_RESULT.format(tool=source)
    return None


def screen_resource(guard: Any, result: Any, *, allow_unscreened: bool = False) -> Any:
    """Screen an MCP ``ReadResourceResult`` with ``on_tool_result``.

    The text of every content item is screened in one call, under the name
    ``read_resource``. When the sidecar does not admit it, the first text item
    carries the sanitised text or a withheld notice and the other text items
    are dropped. Binary contents are withheld unless ``allow_unscreened``.
    """
    types = _types()
    contents = list(result.contents or [])
    texts = [c.text for c in contents if isinstance(getattr(c, "text", None), str)]
    replacement = _screen_text(guard, RESOURCE_SOURCE, texts)
    blobs = any(not isinstance(getattr(c, "text", None), str) for c in contents)
    if replacement is None and (allow_unscreened or not blobs):
        return result

    out: list = []
    replaced = False
    for c in contents:
        if isinstance(getattr(c, "text", None), str):
            if replacement is None:
                out.append(c)
            elif not replaced:
                out.append(types.TextResourceContents(uri=c.uri, mime_type="text/plain", text=replacement))
                replaced = True
        elif allow_unscreened:
            out.append(c)
        else:
            notice = UNSCREENED_CONTENT.format(kind="binary", tool=RESOURCE_SOURCE)
            out.append(types.TextResourceContents(uri=c.uri, mime_type="text/plain", text=notice))
    data = _dump(result)
    data["contents"] = [_dump(c) for c in out]
    return type(result).model_validate(data)


def screen_prompt(guard: Any, result: Any, *, allow_unscreened: bool = False) -> Any:
    """Screen an MCP ``GetPromptResult`` with ``on_tool_result``.

    A prompt is text the server wrote for the agent to read, so it is screened
    like a tool result, under the name ``get_prompt``: the text of every
    message in one call. When the sidecar does not admit it, the first text
    message carries the sanitised text or a withheld notice and the other text
    messages are dropped. Images, audio and binary resources are withheld
    unless ``allow_unscreened``.
    """
    texts: list[str] = []
    screenable: list[bool] = []
    for message in result.messages or []:
        block = message.content
        kind = getattr(block, "type", None)
        resource = getattr(block, "resource", None)
        if kind == "text":
            texts.append(block.text)
        elif kind == "resource" and isinstance(getattr(resource, "text", None), str):
            texts.append(resource.text)
        elif kind == "resource_link":
            texts.append(" ".join(str(v) for v in (block.uri, getattr(block, "description", None)) if v))
        else:
            screenable.append(False)
            continue
        screenable.append(True)
    replacement = _screen_text(guard, PROMPT_SOURCE, texts)
    if replacement is None and (allow_unscreened or all(screenable)):
        return result

    messages: list = []
    replaced = False
    for message, ok in zip(result.messages or [], screenable):
        if ok:
            if replacement is None:
                messages.append(_dump(message))
            elif not replaced:
                messages.append({"role": message.role, "content": _dump(_text(replacement))})
                replaced = True
        elif allow_unscreened:
            messages.append(_dump(message))
        else:
            kind = getattr(message.content, "type", None) or "unknown"
            notice = UNSCREENED_CONTENT.format(kind=kind, tool=PROMPT_SOURCE)
            messages.append({"role": message.role, "content": _dump(_text(notice))})
    data = _dump(result)
    data["messages"] = messages
    return type(result).model_validate(data)

class GuardedClient:
    """An MCP client whose tool calls and results ACF decides on.

    ``call_tool`` is checked before the call and its result screened after.
    ``read_resource`` and ``get_prompt`` return server-written text the agent
    reads, so their results are screened too. Everything else is delegated to
    the wrapped client unchanged; tool, resource and prompt descriptions from
    ``list_*`` are not screened.
    """

    def __init__(
        self,
        client: Any,
        guard: Any,
        *,
        raise_on_block: bool = False,
        allow_unscreened: bool = False,
    ) -> None:
        self._client = client
        self._guard = guard
        self._raise_on_block = raise_on_block
        self._allow_unscreened = allow_unscreened

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        params = dict(arguments or {})
        decision = await asyncio.to_thread(self._guard.on_tool_call, name, params)
        if decision == Decision.BLOCK:
            if self._raise_on_block:
                raise FirewallBlocked(f"ACF blocked {name}", hook="on_tool_call")
            return _error_result(BLOCKED_CALL.format(tool=name))
        result = await self._client.call_tool(name, arguments, *args, **kwargs)
        return await asyncio.to_thread(
            screen_result, self._guard, name, result, allow_unscreened=self._allow_unscreened
        )

    async def read_resource(self, *args: Any, **kwargs: Any) -> Any:
        result = await self._client.read_resource(*args, **kwargs)
        return await asyncio.to_thread(
            screen_resource, self._guard, result, allow_unscreened=self._allow_unscreened
        )

    async def get_prompt(self, *args: Any, **kwargs: Any) -> Any:
        result = await self._client.get_prompt(*args, **kwargs)
        return await asyncio.to_thread(
            screen_prompt, self._guard, result, allow_unscreened=self._allow_unscreened
        )


def guard_client(client: Any, guard: Any, *, raise_on_block: bool = False, allow_unscreened: bool = False) -> GuardedClient:
    """Wrap an MCP client so its tool calls and results pass through ACF.

    Resources it reads and prompts it gets are screened like tool results,
    under the names ``read_resource`` and ``get_prompt``.

    Args:
        client: An MCP client: ``mcp.Client``, ``mcp.ClientSession``, or
            anything with an async ``call_tool(name, arguments)``.
        guard: A ``Firewall`` or a ``Session``. A session also enforces its
            task scope and the provenance of argument values.
        raise_on_block: Raise ``FirewallBlocked`` instead of returning an error
            result to the agent when a call is blocked.
        allow_unscreened: Pass images, audio and binary resources through
            unscreened instead of withholding them.

    A ``FirewallError`` (the sidecar cannot be reached) propagates: the call is
    not made. Raised inside ``async with Client(...)``, it and
    ``FirewallBlocked`` reach the caller wrapped in an exception group by the
    MCP client's task group (``except*`` on Python 3.11+).
    """
    return GuardedClient(client, guard, raise_on_block=raise_on_block, allow_unscreened=allow_unscreened)


# ── Proxy ────────────────────────────────────────────────────────────────────


async def _all_tools(client: Any) -> list:
    tools, cursor = [], None
    while True:
        page = await client.list_tools(cursor=cursor)
        tools.extend(page.tools)
        cursor = getattr(page, "next_cursor", None)
        if not cursor:
            return tools


async def build_proxy(upstreams: dict[str, Any], guard: Any, *, allow_unscreened: bool = False, name: str = "acf-proxy"):
    """An MCP server exposing the tools of ``upstreams`` through ACF.

    Args:
        upstreams: Connected ``mcp.Client`` instances by server name.
        guard: The ``Session`` (or ``Firewall``) every call goes through.

    Raises:
        ValueError: If two upstream servers expose a tool with the same name;
            ACF policy names tools, so each name must mean one tool.
    """
    from mcp.server.lowlevel import Server

    types = _types()
    routes: dict[str, tuple[str, GuardedClient]] = {}
    tools: list = []
    for server_name, client in upstreams.items():
        guarded = guard_client(client, guard, allow_unscreened=allow_unscreened)
        for tool in await _all_tools(client):
            if tool.name in routes:
                raise ValueError(
                    f"tool {tool.name!r} is exposed by both {routes[tool.name][0]!r} and {server_name!r}"
                )
            routes[tool.name] = (server_name, guarded)
            tools.append(tool)

    async def on_list_tools(ctx: Any, params: Any) -> Any:
        return types.ListToolsResult(tools=tools)

    async def on_call_tool(ctx: Any, params: Any) -> Any:
        route = routes.get(params.name)
        if route is None:
            return _error_result(f"Unknown tool: {params.name}")
        try:
            return await route[1].call_tool(params.name, params.arguments or {})
        except FirewallError:
            # Fail closed: with no decision, the call is not made.
            return _error_result(UNAVAILABLE.format(tool=params.name))

    return Server(name, on_list_tools=on_list_tools, on_call_tool=on_call_tool)


def load_config(path: str) -> dict[str, Any]:
    """Read and check a proxy config file."""
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    servers = config.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        raise ValueError(f"{path}: mcpServers must name at least one server")
    for name, spec in servers.items():
        if not isinstance(spec, dict) or not isinstance(spec.get("command"), str):
            raise ValueError(f"{path}: mcpServers.{name} needs a command")
    acf = config.get("acf", {})
    unknown = set(acf) - {"session_id", "allowed_tools", "trusted_values", "tool_constraints"}
    if unknown:
        raise ValueError(f"{path}: unknown acf keys {sorted(unknown)}")
    return config


async def run_proxy(config: dict[str, Any], firewall: Any = None, *, allow_unscreened: bool = False) -> None:
    """Serve the proxy over stdio until the agent disconnects."""
    from mcp import Client, StdioServerParameters
    from mcp.server.stdio import stdio_server

    if firewall is None:
        from ..firewall import Firewall

        firewall = Firewall()
    # Raises FirewallError if the sidecar rejects the scope: the proxy never
    # serves tools under a scope the sidecar did not accept.
    session = firewall.session(**config.get("acf", {}))
    async with AsyncExitStack() as stack:
        upstreams = {}
        for name, spec in config["mcpServers"].items():
            params = StdioServerParameters(
                command=spec["command"], args=spec.get("args", []), env=spec.get("env"), cwd=spec.get("cwd")
            )
            upstreams[name] = await stack.enter_async_context(Client(params))
        server = await build_proxy(upstreams, session, allow_unscreened=allow_unscreened)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None, *, firewall_factory: Callable[[], Any] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m acf.adapters.mcp",
        description="Serve upstream MCP servers' tools through ACF, in one session.",
    )
    parser.add_argument("config", help="JSON file with mcpServers and acf (the session's task scope)")
    parser.add_argument(
        "--allow-unscreened", action="store_true", help="pass images, audio and binary resources through"
    )
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        firewall = firewall_factory() if firewall_factory else None
        asyncio.run(run_proxy(config, firewall, allow_unscreened=args.allow_unscreened))
    except Exception as exc:
        # The MCP clients' task groups wrap errors in exception groups.
        while len(getattr(exc, "exceptions", ())) == 1:
            exc = exc.exceptions[0]
        if not isinstance(exc, (OSError, ValueError, FirewallError)):
            raise
        # stdout is the MCP channel; errors go to stderr.
        print(f"acf mcp proxy: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
