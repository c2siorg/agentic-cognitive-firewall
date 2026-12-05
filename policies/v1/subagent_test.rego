# ACF — Sub-agent Delegation Policy Tests
# Validates: a delegation must name a permitted sub-agent, can only narrow the
# parent's scope and the global allowlist, and is blocked on injection signals,
# a high score or a sidecar rejection.

package acf.policy.subagent_test

import future.keywords.if
import data.acf.policy.subagent

_input(sub) := {
    "subagent": sub,
    "score": 0.0,
    "signals": [],
    "provenance": "agent", "session_id": "parent", "hook_type": "on_subagent",
}

_scoped(sub, tools) := object.union(_input(sub), {"state": {"task": {"allowed_tools": tools}}})

test_delegation_with_no_scope_or_allowlist_allowed if {
    subagent.decision == "ALLOW" with input as _input({"agent": "payments"})
        with data.config as {}
}

test_agent_on_allowlist_allowed if {
    subagent.decision == "ALLOW" with input as _input({"agent": "payments"})
        with data.config.subagent_allowlist as ["payments", "research"]
}

test_agent_off_allowlist_blocked if {
    subagent.decision == "BLOCK" with input as _input({"agent": "shell"})
        with data.config.subagent_allowlist as ["payments"]
}

test_empty_allowlist_permits_no_agent if {
    subagent.decision == "BLOCK" with input as _input({"agent": "payments"})
        with data.config.subagent_allowlist as []
}

test_child_tools_within_parent_scope_allowed if {
    subagent.decision == "ALLOW"
        with input as _scoped({"agent": "payments", "allowed_tools": ["send_money"]}, ["read_file", "send_money"])
        with data.config as {}
}

test_child_tools_widening_parent_scope_blocked if {
    subagent.decision == "BLOCK"
        with input as _scoped({"agent": "payments", "allowed_tools": ["send_money", "update_password"]}, ["read_file", "send_money"])
        with data.config as {}
}

test_child_without_tools_inherits_parent_scope_allowed if {
    subagent.decision == "ALLOW"
        with input as _scoped({"agent": "payments"}, ["read_file"])
        with data.config as {}
}

test_empty_child_scope_allowed if {
    subagent.decision == "ALLOW"
        with input as _scoped({"agent": "payments", "allowed_tools": []}, ["read_file"])
        with data.config as {}
}

test_child_tools_outside_global_allowlist_blocked if {
    subagent.decision == "BLOCK"
        with input as _input({"agent": "payments", "allowed_tools": ["send_money"]})
        with data.config.tool_allowlist as ["read_file"]
}

test_child_tools_within_global_allowlist_allowed if {
    subagent.decision == "ALLOW"
        with input as _input({"agent": "payments", "allowed_tools": ["read_file"]})
        with data.config.tool_allowlist as ["read_file", "send_money"]
}

test_injection_in_task_blocked if {
    subagent.decision == "BLOCK"
        with input as object.union(_input({"agent": "payments"}),
            {"signals": [{"category": "instruction_override", "score": 0.85}], "score": 0.85})
        with data.config as {}
}

test_embedded_instruction_blocked_even_below_threshold if {
    subagent.decision == "BLOCK"
        with input as object.union(_input({"agent": "payments"}),
            {"signals": [{"category": "embedded_instruction", "score": 0.3}], "score": 0.3})
        with data.config as {}
}

test_elevated_score_blocked if {
    subagent.decision == "BLOCK"
        with input as object.union(_input({"agent": "payments"}), {"score": 0.4})
        with data.config as {}
}

test_sidecar_rejection_signal_blocks if {
    subagent.decision == "BLOCK"
        with input as object.union(_input({"agent": "payments"}),
            {"signals": [{"category": "subagent:session_exists", "score": 1.0}]})
        with data.config as {}
}
