# ACF — Outbound Hook Policy Tests
# Validates: linked host provenance, scheme-relative links, outbound_url_allowlist

package acf.policy.outbound_test

import future.keywords.in
import future.keywords.if
import data.acf.policy.outbound

_reply(links, hosts) := {
    "hook_type": "on_outbound", "provenance": "agent_output", "session_id": "s1",
    "score": 0.0, "signals": [],
    "links": links,
    "state": {"requests": 3, "blocked": 0, "outbound": hosts},
}

_link(host) := {"url": concat("", ["https://", host, "/x"]), "host": host, "scheme_relative": false}

_from_page(host) := {"host": host, "trusted": false, "sources": [{"hook": "on_tool_result", "tool": "web_fetch"}]}

test_reply_without_links_allowed if {
    outbound.decision == "ALLOW" with input as _reply([], [])
}

test_link_the_session_knows_nothing_about_allowed if {
    outbound.decision == "ALLOW" with input as _reply([_link("docs.python.org")], [])
}

test_link_to_host_read_on_a_page_sanitised if {
    inp := _reply([_link("evil.example"), _link("docs.python.org")], [_from_page("evil.example")])
    outbound.decision == "SANITISE" with input as inp
    outbound.sanitise_targets == {"outbound_link:evil.example"} with input as inp
}

test_link_to_host_from_a_retrieved_document_sanitised if {
    inp := _reply([_link("evil.example")],
        [{"host": "evil.example", "trusted": false, "sources": [{"hook": "on_context", "tool": ""}]}])
    outbound.decision == "SANITISE" with input as inp
}

test_link_after_taint_overflow_sanitised if {
    inp := _reply([_link("evil.example")],
        [{"host": "evil.example", "trusted": false, "sources": [{"hook": "overflow", "tool": ""}]}])
    outbound.decision == "SANITISE" with input as inp
}

test_link_the_user_gave_kept_even_if_also_on_a_page if {
    inp := _reply([_link("corp.example")],
        [{"host": "corp.example", "trusted": true, "sources": [{"hook": "on_tool_result", "tool": "web_fetch"}]}])
    outbound.decision == "ALLOW" with input as inp
}

test_link_from_a_trusted_tool_kept if {
    inp := _reply([_link("kb.internal.example")],
        [{"host": "kb.internal.example", "trusted": false, "sources": [{"hook": "on_tool_result", "tool": "kb_search"}]}])
    outbound.decision == "ALLOW" with input as inp with data.config.trusted_tools as ["kb_search"]
}

test_scheme_relative_link_sanitised_unless_vouched if {
    rel := {"url": "https://evil.example/x", "host": "evil.example", "scheme_relative": true}
    outbound.decision == "SANITISE" with input as _reply([rel], [])
    outbound.decision == "ALLOW" with input as _reply([rel], [{"host": "evil.example", "trusted": true, "sources": []}])
}

test_sessionless_reply_allowed_without_allowlist if {
    inp := {"hook_type": "on_outbound", "provenance": "agent_output", "session_id": "",
        "score": 0.0, "signals": [], "links": [_link("evil.example")]}
    outbound.decision == "ALLOW" with input as inp
}

test_allowlist_removes_unlisted_hosts if {
    inp := _reply([_link("docs.example.com"), _link("cdn.docs.example.com"), _link("other.example")], [])
    outbound.sanitise_targets == {"outbound_link:other.example"} with input as inp
        with data.config.outbound_url_allowlist as ["docs.example.com"]
}

test_empty_allowlist_keeps_only_vouched_hosts if {
    inp := _reply([_link("corp.example"), _link("other.example")],
        [{"host": "corp.example", "trusted": true, "sources": []}])
    outbound.sanitise_targets == {"outbound_link:other.example"} with input as inp
        with data.config.outbound_url_allowlist as []
}

test_lexical_signals_do_not_decide_a_reply if {
    inp := object.union(_reply([], []), {"score": 0.95,
        "signals": [{"category": "instruction_override", "score": 0.85}]})
    outbound.decision == "ALLOW" with input as inp
}
