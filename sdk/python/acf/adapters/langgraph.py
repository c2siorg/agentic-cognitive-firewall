"""
FirewallNode — drop-in node for LangGraph.

Wraps a Firewall in a node you can insert anywhere in a StateGraph. Picks one
of the hooks (on_prompt, on_context, on_tool_call, on_memory, on_tool_result)
and runs it on whatever value you point it at in state. A Session works in
place of a Firewall, so a node can enforce a session's task scope.

If the firewall says BLOCK, the node raises FirewallBlocked — a real exception
that propagates out of the graph run so the caller can stop. If it says
SANITISE, the node writes the cleaned value back to state. If it says ALLOW,
nothing changes.

GuardedStore wraps a LangGraph store (BaseStore) so every item the agent
writes is checked and stamped by the sidecar, and every item it reads back is
admitted only with a stamp that matches it. Pass it where the graph takes its
store: graph.compile(store=GuardedStore(InMemoryStore(), session)).

langgraph itself is not a required dependency. This module imports without it;
you only need it installed to actually run a graph or build a GuardedStore.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Iterable, Literal, Optional

from ..firewall import Firewall
from ..models import Decision, SanitiseResult, ChunkResult, FirewallBlocked

try:
    from langgraph.store.base import (
        BaseStore as _BaseStore,
        GetOp,
        Item,
        PutOp,
        SearchItem,
        SearchOp,
    )

    _LANGGRAPH_STORE = True
except ImportError:  # pragma: no cover - exercised only without langgraph
    _BaseStore = object  # type: ignore[assignment,misc]
    _LANGGRAPH_STORE = False


HookType = Literal["on_prompt", "on_context", "on_tool_call", "on_memory", "on_tool_result"]
_HOOKS = ("on_prompt", "on_context", "on_tool_call", "on_memory", "on_tool_result")


class FirewallNode:
    """A LangGraph node that runs a firewall check on a value in state.

    Example:
        from langgraph.graph import StateGraph
        from acf import Firewall
        from acf.adapters.langgraph import FirewallNode

        fw = Firewall()

        graph = StateGraph(MyState)
        graph.add_node("prompt_guard", FirewallNode(
            firewall=fw,
            hook="on_prompt",
            input_key="user_message",
        ))

    Args:
        firewall:   The Firewall to use, or a Session to also enforce its task
                    scope and the provenance of argument values.
        hook:       Which hook to run. One of on_prompt, on_context,
                    on_tool_call, on_memory, on_tool_result.

    To guard the tools an agent node calls, wrap them with
    acf.adapters.langchain.guard_tools instead: it checks every call and
    screens every result, which a node placed before or after the agent
    cannot do.
        input_key:  Where to read the value from in state.
        output_key: Where to write the result back. Defaults to input_key.
        on_block:   Optional callback (state, decision) -> None. Runs right
                    before FirewallBlocked is raised. Handy for logging.

    Raises:
        FirewallBlocked: On a BLOCK decision.
    """

    def __init__(
        self,
        firewall: Firewall,
        hook: HookType,
        input_key: str,
        output_key: Optional[str] = None,
        on_block: Optional[Callable[[dict, Decision], None]] = None,
    ) -> None:
        if hook not in _HOOKS:
            raise ValueError(
                f"Invalid hook {hook!r}. Must be one of: " + ", ".join(_HOOKS)
            )
        self._firewall = firewall
        self._hook = hook
        self._input_key = input_key
        self._output_key = output_key or input_key
        self._on_block = on_block

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        """Run the firewall check on the configured state key."""
        if self._input_key not in state:
            raise KeyError(
                f"FirewallNode: state is missing required key {self._input_key!r}"
            )

        value = state[self._input_key]
        decision = self._dispatch(value)

        # Blocked — let the caller log if they want, then stop the run.
        if decision == Decision.BLOCK:
            if self._on_block is not None:
                self._on_block(state, decision)
            raise FirewallBlocked(
                f"FirewallNode blocked input at hook {self._hook}",
                hook=self._hook,
            )

        # Sanitised — swap the cleaned value back into state.
        if isinstance(decision, SanitiseResult):
            return {self._output_key: decision.sanitised_text}

        # on_context returns a list of per-chunk results — handled separately.
        if self._hook == "on_context" and isinstance(decision, list):
            return self._handle_context_result(decision)

        # Allowed — nothing to update.
        return {}

    def _dispatch(self, value: Any) -> Any:
        """Call the right hook on the firewall with the value from state."""
        if self._hook == "on_prompt":
            if not isinstance(value, str):
                raise TypeError(
                    f"on_prompt expects str, got {type(value).__name__}"
                )
            return self._firewall.on_prompt(value)

        if self._hook == "on_context":
            if not isinstance(value, list):
                raise TypeError(
                    f"on_context expects list[str], got {type(value).__name__}"
                )
            return self._firewall.on_context(value)

        if self._hook == "on_tool_call":
            if not isinstance(value, dict) or "name" not in value:
                raise TypeError(
                    "on_tool_call expects dict with 'name' and 'params' keys"
                )
            return self._firewall.on_tool_call(
                name=value["name"],
                params=value.get("params", {}),
            )

        if self._hook == "on_memory":
            if not isinstance(value, dict) or "key" not in value or "value" not in value:
                raise TypeError(
                    "on_memory expects dict with 'key', 'value', and 'op' keys"
                )
            return self._firewall.on_memory(
                key=value["key"],
                value=value["value"],
                op=value.get("op", "write"),
            )

        if self._hook == "on_tool_result":
            if not isinstance(value, dict) or "tool" not in value or "result" not in value:
                raise TypeError(
                    "on_tool_result expects dict with 'tool' and 'result' keys"
                )
            return self._firewall.on_tool_result(
                tool=value["tool"],
                result=value["result"],
            )

        raise RuntimeError(f"Unreachable hook: {self._hook}")

    def _handle_context_result(
        self, results: list[ChunkResult]
    ) -> dict[str, Any]:
        """Drop blocked chunks, swap in sanitised text where present, keep the rest."""
        kept: list[str] = []
        for r in results:
            if r.decision == Decision.BLOCK:
                # Blocked chunk — drop it without stopping the whole run.
                continue
            if r.decision == Decision.SANITISE and r.sanitised_text is not None:
                kept.append(r.sanitised_text)
            else:
                kept.append(r.original)
        return {self._output_key: kept}


# ── GuardedStore ──────────────────────────────────────────────────────────────

STAMP_FIELD = "_acf_stamp"


def _memory_key(namespace: tuple[str, ...], key: str) -> str:
    """The ACF memory key for a store item: namespace labels and key joined by
    "/", with "%" and "/" escaped so two different paths never share a key."""
    parts = [*namespace, key]
    return "/".join(p.replace("%", "%25").replace("/", "%2F") for p in parts)


def _canonical(value: dict[str, Any]) -> str:
    """The text ACF checks and stamps for an item value: its JSON with sorted
    keys and no whitespace, so the same value always gives the same text."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class GuardedStore(_BaseStore):  # type: ignore[misc,valid-type]
    """A LangGraph store whose items pass through ACF on the way in and out.

    Example:
        from langgraph.store.memory import InMemoryStore
        from acf import Firewall
        from acf.adapters.langgraph import GuardedStore

        session = Firewall().session(allowed_tools=["read_file", "send_money"])
        graph = builder.compile(store=GuardedStore(InMemoryStore(), session))

    Writes: each item value is checked with memory_write. A blocked write
    raises FirewallBlocked and nothing is stored. A sanitised write stores the
    sanitised value. The stored value carries the sidecar's stamp in the
    ``_acf_stamp`` field.

    Reads (get and search): each item is checked with memory_read and its
    stamp, and returned without the stamp field. An item whose value, key or
    namespace changed since it was written, or that has no stamp, is blocked:
    by default the read raises FirewallBlocked; with on_block="skip", a get
    returns None and a search leaves the item out. With a Session, the values
    the stamp lists as untrusted become untrusted in that session, so a
    consequential tool call that repeats one is blocked, even in a later
    session than the one that wrote it.

    Deletes and namespace listings pass through unchecked.

    Args:
        store:    The store to wrap, e.g. InMemoryStore or PostgresStore.
        firewall: A Firewall, or a Session so reads carry taint into it.
        on_block: "raise" (default) or "skip", for blocked reads.
    """

    def __init__(self, store: Any, firewall: Any, *, on_block: Literal["raise", "skip"] = "raise") -> None:
        if not _LANGGRAPH_STORE:
            raise ImportError("GuardedStore needs langgraph. Install with: pip install 'acf-sdk[langgraph]'")
        if on_block not in ("raise", "skip"):
            raise ValueError("on_block must be 'raise' or 'skip'")
        self._store = store
        self._firewall = firewall
        self._on_block = on_block
        self.supports_ttl = getattr(store, "supports_ttl", False)
        self.ttl_config = getattr(store, "ttl_config", None)

    @property
    def store(self) -> Any:
        """The wrapped store."""
        return self._store

    def batch(self, ops: Iterable[Any]) -> list[Any]:
        ops = list(ops)
        results = self._store.batch([self._before(op) for op in ops])
        return [self._after(op, r) for op, r in zip(ops, results)]

    async def abatch(self, ops: Iterable[Any]) -> list[Any]:
        ops = list(ops)
        prepared = [await asyncio.to_thread(self._before, op) for op in ops]
        results = await self._store.abatch(prepared)
        return [await asyncio.to_thread(self._after, op, r) for op, r in zip(ops, results)]

    # ── writes ────────────────────────────────────────────────────────────────

    def _before(self, op: Any) -> Any:
        if not isinstance(op, PutOp) or op.value is None:
            return op
        value = {k: v for k, v in op.value.items() if k != STAMP_FIELD}
        text = _canonical(value)
        w = self._firewall.memory_write(_memory_key(op.namespace, op.key), text)
        if not w.stored:
            raise FirewallBlocked(
                f"ACF blocked the memory write to {_memory_key(op.namespace, op.key)}",
                hook="on_memory",
            )
        if w.value != text:
            # Sanitised: store the cleaned value, which must still be a JSON
            # object that reads back as exactly the text the stamp covers.
            try:
                value = json.loads(w.value)
            except (TypeError, json.JSONDecodeError):
                value = None
            if not isinstance(value, dict) or _canonical(value) != w.value:
                raise FirewallBlocked(
                    "ACF sanitised the memory write and the result is not a JSON object "
                    "that can be stored as an item; nothing was stored",
                    hook="on_memory",
                )
        return PutOp(op.namespace, op.key, {**value, STAMP_FIELD: w.stamp}, op.index, op.ttl)

    # ── reads ─────────────────────────────────────────────────────────────────

    def _after(self, op: Any, result: Any) -> Any:
        if isinstance(op, GetOp):
            return self._admit(result)
        if isinstance(op, SearchOp):
            return [item for item in (self._admit(r) for r in result) if item is not None]
        return result

    def _admit(self, item: Any) -> Any:
        if item is None:
            return None
        value = dict(item.value)
        stamp = value.pop(STAMP_FIELD, None)
        key = _memory_key(item.namespace, item.key)
        decision = self._firewall.memory_read(key, _canonical(value), stamp if isinstance(stamp, str) else None)
        if getattr(decision, "decision", decision) is Decision.BLOCK:
            if self._on_block == "skip":
                return None
            raise FirewallBlocked(f"ACF blocked the memory read of {key}", hook="on_memory")
        if isinstance(item, SearchItem):
            return SearchItem(item.namespace, item.key, value, item.created_at, item.updated_at, item.score)
        return Item(
            value=value, key=item.key, namespace=item.namespace,
            created_at=item.created_at, updated_at=item.updated_at,
        )
