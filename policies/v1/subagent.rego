# ACF — Sub-agent Delegation Hook Policy
# Scope: on_subagent
#
# A session hands a task to a sub-agent, which runs in a new child session.
# The sidecar has already checked that the delegation parses, comes from a
# session and names a new child session; when this policy allows it, the
# sidecar creates the child with the parent's untrusted and trusted values,
# so the provenance rule still holds inside the sub-agent.
#
# This policy decides whether the delegation may happen:
#   Permission  → the sub-agent must be on subagent_allowlist (omit the key
#                 to allow any sub-agent)
#   Task scope  → the child's tools must stay within the parent's scope and
#                 the global tool allowlist: a delegation can only narrow
#   Detection   → injection signals in the task text BLOCK; the text was
#                 usually written by a model that read untrusted content
#   Containment → a risk score of 0.4 or more BLOCKs; a task is not rewritten

package acf.policy.subagent

import future.keywords.in
import future.keywords.if
import future.keywords.every

default decision := "BLOCK"

decision := "ALLOW" if {
    not _rejected_by_sidecar
    _agent_is_permitted
    _within_parent_scope
    _within_global_allowlist
    not _has_detection_signal
    input.score < 0.4
}

# In strict mode the sidecar hard-blocks a bad delegation before policy
# runs; in non-strict mode its subagent:* signal arrives here.
_rejected_by_sidecar if {
    some sig in input.signals
    startswith(sig.category, "subagent:")
}

_agent_is_permitted if {
    not data.config.subagent_allowlist
}

_agent_is_permitted if {
    input.subagent.agent in data.config.subagent_allowlist
}

# No child tools declared: the child gets the parent's scope as it is.
_within_parent_scope if {
    not input.subagent.allowed_tools
}

# The parent has no scope: only the global allowlist bounds the child.
_within_parent_scope if {
    input.subagent.allowed_tools
    not input.state.task
}

_within_parent_scope if {
    every tool in input.subagent.allowed_tools {
        tool in input.state.task.allowed_tools
    }
}

_within_global_allowlist if {
    not input.subagent.allowed_tools
}

_within_global_allowlist if {
    not data.config.tool_allowlist
}

_within_global_allowlist if {
    every tool in input.subagent.allowed_tools {
        tool in data.config.tool_allowlist
    }
}

_has_detection_signal if {
    some sig in input.signals
    sig.category in {
        "instruction_override", "role_escalation", "jailbreak_pattern",
        "obfuscation_escalation", "policy_integrity", "indirect_injection",
        "context_manipulation", "embedded_instruction",
    }
    sig.score > 0.0
}
