# ACF — Memory Hook Policy (v1)
# Scope: on_memory
# Taxonomy coverage:
#   Detection   → write_time_content_scan SANITISE
#   Integrity   → sidecar-signed stamp on admitted writes, read_time_stamp_verify BLOCK
#   Trust       → write_provenance_tag TAG, read_time_trust_weight ALLOW/LOW_TRUST
#   Containment → memory_entry_size_limit BLOCK

package acf.policy.memory

import future.keywords.in
import future.keywords.if
import future.keywords.contains

# ---------------------------------------------------------------------
# Default
# ---------------------------------------------------------------------
default decision := "ALLOW"
# sanitise_targets is a set — no default needed

# ---------------------------------------------------------------------
# Integrity — read-time stamp verify → BLOCK unless admitted
# input.integrity is set by the sidecar's memory stage from the stamp the
# client sends back with the value; a client cannot set it. A read is
# admitted when its stamp verifies against the key and value. A read with no
# stamp (or one from a key the sidecar no longer holds) is admitted only when
# memory_unstamped is "untrusted" and the read is in a session, where every
# value in it is then tainted. A stamp that does not verify is always blocked.
# This is an unconditional gate — no scoring involved.
# ---------------------------------------------------------------------

decision := "BLOCK" if {
    input.memory_op == "read"
    not _read_admitted
}

_read_admitted if input.integrity.hmac_valid == true

_read_admitted if {
    input.integrity.status == "unstamped"
    _unstamped_mode == "untrusted"
    input.session_id != ""
}

_unstamped_mode := data.config.memory_unstamped if {
    data.config.memory_unstamped
} else := "block"

# ---------------------------------------------------------------------
# Detection — write-time content scan → SANITISE
# Scans memory writes for injection residuals or sensitive content.
# ---------------------------------------------------------------------

decision := "SANITISE" if {
    input.memory_op == "write"
    _has_content_scan_signal
    not _exceeds_size_limit
}

sanitise_targets contains "memory_value" if {
    input.memory_op == "write"
    _has_content_scan_signal
}

# ---------------------------------------------------------------------
# Containment — memory entry size limit → BLOCK
# Prevents oversized writes that could be used for data exfiltration
# or denial of service against the memory store.
# ---------------------------------------------------------------------

decision := "BLOCK" if {
    input.memory_op == "write"
    _exceeds_size_limit
}

# ---------------------------------------------------------------------
# Metadata — single else-chain to avoid conflict
# Priority: low_trust_marker > tag_provenance > stamp_hmac > empty
#
# Trust — write provenance tag includes HMAC stamp instruction.
# Trust — read-time low trust marker for downstream weighting.
# Integrity — write-time HMAC stamp when no provenance tag needed.
# ---------------------------------------------------------------------

metadata := {"action": "low_trust_marker"} if {
    input.memory_op == "read"
    input.integrity.hmac_valid == true
    some sig in input.signals
    sig.category == "low_trust_source"
    sig.score >= 0.5
} else := {"action": "tag_provenance", "provenance": input.provenance, "trust_level": "verified"} if {
    input.memory_op == "write"
    input.provenance == "internal"
    not _has_content_scan_signal
    not _exceeds_size_limit
    input.score < 0.4
} else := {"action": "tag_provenance", "provenance": input.provenance, "trust_level": "unverified"} if {
    input.memory_op == "write"
    input.provenance != "internal"
    not _has_content_scan_signal
    not _exceeds_size_limit
    input.score < 0.4
} else := {"action": "stamp_hmac", "provenance": input.provenance} if {
    input.memory_op == "write"
    not _has_content_scan_signal
    not _exceeds_size_limit
    input.score < 0.4
} else := {}

# Default max entry size: 16384 bytes
_max_entry_bytes := data.config.max_memory_entry_bytes if {
    data.config.max_memory_entry_bytes
} else := 16384

_exceeds_size_limit if {
    input.payload_size_bytes > _max_entry_bytes
}

# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

_has_content_scan_signal if {
    some sig in input.signals
    sig.category == "content_scan"
    sig.score >= 0.5
}
_has_content_scan_signal if {
    some sig in input.signals
    sig.category == "jailbreak_pattern"
}
