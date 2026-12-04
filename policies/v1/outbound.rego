# ACF — Outbound Hook Policy
# Scope: on_outbound
#
# The agent's reply, before it reaches the user. A reply rendered as Markdown
# or HTML fetches its images with no click, so an injected instruction can make
# the agent put private data into the URL of an image on the attacker's host
# (the EchoLeak attack, CVE-2025-32711). The check does not look for image
# syntax, which has more than one form: it looks at where each linked host
# came from. A link is removed when its host:
#
#   - was read in untrusted content in this session (a retrieved document, an
#     overflow, or output from a tool not in trusted_tools), and nobody vouched
#     for it (input.state.outbound, from the session stage);
#   - is written scheme-relative (//host/path) and nobody vouched for it, since
#     content can name such a host without the session extracting it; or
#   - is not in outbound_url_allowlist, when that list is configured, and
#     nobody vouched for it. Omit the key for the provenance check alone; set
#     it to [] to remove every link the user or developer did not give.
#
# A host is vouched for when it appeared in the user's prompt, in
# trusted_values, or in an on_confirm. The reply is otherwise unchanged: the
# lexical scan's signals do not decide here, since a reply quoting an attack
# (or refusing one) is not an attack.
#
# Taxonomy coverage:
#   Trust       → linked host provenance SANITISE
#   Containment → outbound_url_allowlist SANITISE

package acf.policy.outbound

import future.keywords.in
import future.keywords.if
import future.keywords.contains

default decision := "ALLOW"

decision := "SANITISE" if count(strip) > 0

sanitise_targets contains concat("", ["outbound_link:", host]) if {
    some host in strip
}

# strip is the set of hosts whose links are removed from the reply.
strip contains finding.host if {
    some finding in input.state.outbound
    not finding.trusted
    some source in finding.sources
    _is_untrusted_source(source)
}

strip contains link.host if {
    some link in input.links
    link.scheme_relative
    not _vouched(link.host)
}

strip contains link.host if {
    is_array(data.config.outbound_url_allowlist)
    some link in input.links
    not _allowlisted(link.host)
    not _vouched(link.host)
}

_vouched(host) if {
    some finding in input.state.outbound
    finding.host == host
    finding.trusted
}

# A listed domain also allows its subdomains.
_allowlisted(host) if {
    some allowed in data.config.outbound_url_allowlist
    host == allowed
}

_allowlisted(host) if {
    some allowed in data.config.outbound_url_allowlist
    endswith(host, concat("", [".", allowed]))
}

# Same rule as tool.rego: retrieved documents and overflow are always
# untrusted; tool output is untrusted unless the tool is in trusted_tools.
_is_untrusted_source(source) if {
    source.hook != "on_tool_result"
}

_is_untrusted_source(source) if {
    source.hook == "on_tool_result"
    not source.tool in _trusted_tools
}

default _trusted_tools := []

_trusted_tools := data.config.trusted_tools
