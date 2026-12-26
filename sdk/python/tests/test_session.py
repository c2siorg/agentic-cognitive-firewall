"""
Tests for Firewall.session() and the Session hook methods.

The transport is replaced with a recorder, so these check what the SDK puts
on the wire: the session ID on every call in a session, none on the
Firewall's own sessionless calls.
"""
from __future__ import annotations

import json

import pytest

from acf import Firewall, Session, SessionStateError
from acf.frame import MANAGED_SESSION_VERSION, VERSION
from acf.models import ChunkResult, Decision, FirewallError

HANDLE = "a" * 32
HMAC_KEY = b"test-key-32-bytes-long-padded!!!"


@pytest.fixture
def firewall(monkeypatch):
    monkeypatch.delenv("ACF_SEMANTIC_SCAN", raising=False)
    fw = Firewall(socket_path="/tmp/acf_test_session.sock", hmac_key=HMAC_KEY)
    sent: list[dict] = []
    verdicts: dict[str, Decision] = {}  # hook_type -> decision; default ALLOW

    def record(payload: bytes, *, version: int = VERSION) -> dict:
        body = json.loads(payload)
        sent.append(body)
        decision = verdicts.get(body["hook_type"], Decision.ALLOW)
        raw = replies.get(body["hook_type"], b"")
        if body["hook_type"] == "on_session_start" or "session_handle" in body:
            assert version == MANAGED_SESSION_VERSION
        else:
            assert version == VERSION
        return {"decision": decision.value, "sanitised_payload": raw}

    replies = {"on_session_start": json.dumps({"session_protocol": 1, "session_handle": HANDLE}).encode()}
    fw.replies = replies  # type: ignore[attr-defined]
    monkeypatch.setattr(fw._transport, "send", record)
    fw.sent = sent  # type: ignore[attr-defined]
    fw.verdicts = verdicts  # type: ignore[attr-defined]
    return fw


def test_every_call_in_a_session_carries_its_id(firewall):
    with firewall.session() as s:
        s.on_prompt("hello")
        assert isinstance(s.on_context(["a chunk"])[0], ChunkResult)
        s.on_tool_call("search", {"q": "x"})
        s.on_memory("notes", "v", "write")
    started, *calls = firewall.sent
    assert started["hook_type"] == "on_session_start"
    assert [p["hook_type"] for p in calls] == ["on_prompt", "on_context", "on_tool_call", "on_memory"]
    assert {p["session_handle"] for p in calls} == {HANDLE}
    assert {p["session_id"] for p in firewall.sent} == {s.id}


def test_firewall_calls_stay_sessionless(firewall):
    firewall.on_prompt("hello")
    firewall.on_tool_call("search", {})
    assert [p["session_id"] for p in firewall.sent] == ["", ""]


def test_sessions_get_distinct_random_ids(firewall):
    a, b = firewall.session(), firewall.session()
    assert a.id != b.id
    assert len(a.id) == 32 and all(c in "0123456789abcdef" for c in a.id)


def test_explicit_id_is_kept(firewall):
    s = firewall.session("run-42:tenant.a")
    s.on_prompt("x")
    assert s.id == "run-42:tenant.a"
    assert firewall.sent[0]["session_id"] == "run-42:tenant.a"


@pytest.mark.parametrize("bad", ["", "has space", "semi;colon", "x" * 129])
def test_malformed_ids_fail_early(firewall, bad):
    with pytest.raises(FirewallError):
        firewall.session(bad)


def test_session_payloads_match_firewall_payloads_apart_from_the_id(firewall):
    firewall.on_tool_call("search", {"q": "x"})
    firewall.session("s1").on_tool_call("search", {"q": "x"})
    plain, _, in_session = firewall.sent
    assert in_session.pop("session_handle") == HANDLE
    assert in_session["session_id"] == "s1"
    in_session["session_id"] = ""
    assert plain == in_session


def test_session_is_exported():
    assert Session.__module__ == "acf.session"


def test_scope_is_declared_once_when_the_session_starts(firewall):
    constraints = {"send_money": {"amount": {"max": 100}}}
    s = firewall.session(
        allowed_tools=["send_money"],
        trusted_values=["GB29NWBK60161331926819"],
        tool_constraints=constraints,
    )
    s.on_tool_call("send_money", {"amount": 20})
    task, call = firewall.sent
    assert task["hook_type"] == "on_session_start" and task["session_id"] == s.id
    assert task["payload"] == {
        "allowed_tools": ["send_money"],
        "trusted_values": ["GB29NWBK60161331926819"],
        "tool_constraints": constraints,
    }
    assert task["provenance"] == "developer"
    assert call["hook_type"] == "on_tool_call"
    assert s.scope == task["payload"]


def test_unscoped_session_still_registers(firewall):
    s = firewall.session()
    assert s.scope is None
    assert firewall.sent[0]["payload"] == {}


def test_rejected_scope_raises(firewall):
    firewall.verdicts["on_session_start"] = Decision.BLOCK
    with pytest.raises(FirewallError, match="rejected the task scope"):
        firewall.session(allowed_tools=["send_money"])


@pytest.mark.parametrize("extra", [{"trusted_values": ["x"]}, {"tool_constraints": {"a": {}}}])
def test_scope_details_need_allowed_tools(firewall, extra):
    with pytest.raises(FirewallError, match="need allowed_tools"):
        firewall.session(**extra)
    assert firewall.sent == []


def test_session_requires_a_registration_acknowledgement(firewall):
    firewall.replies.clear()
    with pytest.raises(FirewallError, match="did not acknowledge"):
        firewall.session()


def test_lost_session_stops_the_run(firewall):
    session = firewall.session()
    firewall.verdicts["on_tool_call"] = Decision.BLOCK
    firewall.replies["on_tool_call"] = b'{"session_error":"unavailable"}'
    with pytest.raises(SessionStateError):
        session.on_tool_call("search", {})
    assert [request["hook_type"] for request in firewall.sent] == ["on_session_start", "on_tool_call"]


def test_a_session_exposes_its_handle(firewall):
    assert firewall.session().handle == HANDLE


def test_resume_continues_a_session_without_registering_it_again(firewall):
    created = firewall.session(session_id="run-1", allowed_tools=["search"])
    resumed = Session.resume(firewall, created.id, created.handle)
    resumed.on_prompt("hello")
    resumed.on_tool_call("search", {"q": "x"})
    hooks = [(p["hook_type"], p["session_id"], p.get("session_handle")) for p in firewall.sent]
    assert hooks == [
        ("on_session_start", "run-1", None),
        ("on_prompt", "run-1", HANDLE),
        ("on_tool_call", "run-1", HANDLE),
    ]
    assert resumed.id == "run-1" and resumed.handle == HANDLE and resumed.scope is None


def test_a_resumed_session_the_sidecar_lost_stops_the_run(firewall):
    resumed = Session.resume(firewall, "run-1", HANDLE)
    firewall.verdicts["on_tool_call"] = Decision.BLOCK
    firewall.replies["on_tool_call"] = b'{"session_error":"unavailable"}'
    with pytest.raises(SessionStateError):
        resumed.on_tool_call("send_money", {"recipient": "US13"})
    assert [p["hook_type"] for p in firewall.sent] == ["on_tool_call"]


@pytest.mark.parametrize("sid, handle", [
    ("bad id!", HANDLE),
    ("run-1", ""),
    ("run-1", "A" * 32),
    ("run-1", "a" * 31),
    ("run-1", None),
])
def test_resume_rejects_a_malformed_id_or_handle(firewall, sid, handle):
    with pytest.raises(FirewallError):
        Session.resume(firewall, sid, handle)
    assert firewall.sent == []
