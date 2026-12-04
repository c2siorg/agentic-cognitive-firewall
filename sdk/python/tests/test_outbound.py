"""
Tests for the on_outbound hook on Firewall and Session, and in the LangGraph
FirewallNode. The transport is replaced with a recorder.
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from acf import Firewall
from acf.adapters.langgraph import FirewallNode
from acf.models import Decision, SanitiseResult

HMAC_KEY = b"test-key-32-bytes-long-padded!!!"


@pytest.fixture
def firewall(monkeypatch):
    monkeypatch.delenv("ACF_SEMANTIC_SCAN", raising=False)
    fw = Firewall(socket_path="/tmp/acf_test_outbound.sock", hmac_key=HMAC_KEY)
    fw.sent = []  # type: ignore[attr-defined]
    fw.reply = {"decision": Decision.ALLOW.value, "sanitised_payload": b""}  # type: ignore[attr-defined]

    def record(payload: bytes) -> dict:
        fw.sent.append(json.loads(payload))
        return fw.reply

    monkeypatch.setattr(fw._transport, "send", record)
    return fw


def test_payload_carries_the_reply_text(firewall):
    assert firewall.on_outbound("See https://docs.python.org/3/") is Decision.ALLOW
    sent = firewall.sent[0]
    assert sent["hook_type"] == "on_outbound"
    assert sent["payload"] == {"text": "See https://docs.python.org/3/"}
    assert sent["provenance"] == "agent_output"
    assert sent["session_id"] == ""
    assert sent["signals"] == []


def test_sanitised_reply_is_unwrapped_to_its_text(firewall):
    firewall.reply = {
        "decision": Decision.SANITISE.value,
        "sanitised_payload": json.dumps({"sanitised": "Done. ![s]([link removed])"}).encode(),
    }
    result = firewall.on_outbound("Done. ![s](https://evil.example/p?d=notes)")
    assert isinstance(result, SanitiseResult)
    assert result.sanitised_text == "Done. ![s]([link removed])"


def test_session_reply_carries_the_session_id(firewall):
    with firewall.session() as s:
        s.on_outbound("hello")
    assert firewall.sent[0]["session_id"] == s.id


# ── LangGraph FirewallNode ───────────────────────────────────────────────────


def node_with(result):
    fw = MagicMock()
    fw.on_outbound.return_value = result
    return fw


def test_node_checks_a_reply_string_and_writes_back_the_sanitised_text():
    fw = node_with(SanitiseResult(Decision.SANITISE, b"", "clean"))
    node = FirewallNode(firewall=fw, hook="on_outbound", input_key="reply")
    assert node({"reply": "dirty"}) == {"reply": "clean"}
    fw.on_outbound.assert_called_once_with("dirty")


def test_node_checks_the_last_message_and_replaces_it_by_id():
    messages = pytest.importorskip("langchain_core.messages")
    reply = messages.AIMessage(content="dirty", id="m2")
    fw = node_with(SanitiseResult(Decision.SANITISE, b"", "clean"))
    node = FirewallNode(firewall=fw, hook="on_outbound", input_key="messages")
    out = node({"messages": [messages.HumanMessage(content="hi", id="m1"), reply]})
    fw.on_outbound.assert_called_once_with("dirty")
    assert [(m.id, m.content) for m in out["messages"]] == [("m2", "clean")]
    assert reply.content == "dirty"


def test_node_leaves_an_allowed_reply_alone():
    node = FirewallNode(firewall=node_with(Decision.ALLOW), hook="on_outbound", input_key="reply")
    assert node({"reply": "fine"}) == {}


def test_node_rejects_a_reply_that_is_not_text():
    node = FirewallNode(firewall=node_with(Decision.ALLOW), hook="on_outbound", input_key="reply")
    with pytest.raises(TypeError):
        node({"reply": {"text": "x"}})
    with pytest.raises(TypeError):
        node({"reply": []})
