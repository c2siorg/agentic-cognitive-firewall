// session.go — the session stage.
// Runs after validate. For a request that names a session, it loads the
// session's state into rc.State so policies can read it as input.state, and
// after the decision it records the request in the session. A request with no
// session_id is evaluated on its own, exactly as before sessions existed.
package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"sort"

	"github.com/acf-sdk/sidecar/internal/state"
	"github.com/acf-sdk/sidecar/internal/taint"
	"github.com/acf-sdk/sidecar/pkg/decision"
	"github.com/acf-sdk/sidecar/pkg/riskcontext"
)

// sessionIDPattern bounds session IDs to a short, printable set, so an ID can
// be logged and keyed safely. The SDK generates 32 hex characters.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// SessionStage hydrates and records per-session state.
type SessionStage struct {
	store state.StateStore
}

// NewSessionStage returns a SessionStage backed by store.
func NewSessionStage(store state.StateStore) *SessionStage {
	return &SessionStage{store: store}
}

func (s *SessionStage) Name() string { return "session" }

// Run loads the session's state into rc.State. It hard-blocks a malformed
// session ID rather than treating the request as sessionless, because a
// sessionless request would skip the session's restrictions.
func (s *SessionStage) Run(rc *riskcontext.RiskContext) (hardBlock bool) {
	if rc.HookType == "on_session_start" {
		// Registration is always explicit, even in diagnostic mode.
		rc.SessionUnavailable = rc.SessionHandle != "" || s.checkTask(rc)
		return rc.SessionUnavailable
	}
	if rc.SessionHandle != "" {
		if !sessionIDPattern.MatchString(rc.SessionID) || rc.HookType == "on_task" {
			rc.SessionUnavailable = true
			return true
		}
	} else {
		if rc.HookType == "on_task" {
			return s.checkTask(rc)
		}
		if rc.SessionID == "" {
			return false
		}
		if !sessionIDPattern.MatchString(rc.SessionID) {
			rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "validate:invalid_session_id"})
			return true
		}
	}
	key := rc.SessionID
	if rc.SessionHandle != "" {
		key = managedSessionKey(key)
	}
	sess := s.store.Get(key)
	if rc.SessionHandle != "" && (sess == nil || sess.Handle != rc.SessionHandle) {
		rc.SessionUnavailable = true
		return true
	}
	if sess != nil {
		view := sess.View()
		if rc.HookType == "on_tool_call" {
			if findings := taintFindings(rc.Payload, sess); len(findings) > 0 {
				// Policy decides from the findings; the signal is for the
				// decision log and per-hook attribution.
				view["taint"] = findings
				rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "taint:untrusted_argument"})
			}
		}
		rc.State = view
	}
	return false
}

// taintFindings lists the values in a tool call's arguments that the session
// read in untrusted content and nobody vouched for. Each finding names the
// argument, the value and every source it was read from. Once the session has
// stopped tracking new values (TaintOverflow), an argument value it does not
// know is reported with an "overflow" source, so policy fails closed rather
// than trusting a value it can no longer vouch for.
func taintFindings(payload any, sess *state.Session) []any {
	if len(sess.Untrusted) == 0 && !sess.TaintOverflow {
		return nil
	}
	m, _ := payload.(map[string]any)
	params, _ := m["params"].(map[string]any)
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []any
	for _, name := range names {
		for _, tok := range taint.Extract(flattenValue(params[name])) {
			key := tok.Key()
			if sess.Trusted[key] {
				continue
			}
			srcs, known := sess.Untrusted[key]
			if !known {
				if !sess.TaintOverflow {
					continue
				}
				srcs = []state.TaintSource{{Hook: "overflow"}}
			}
			sources := make([]any, len(srcs))
			for i, src := range srcs {
				sources[i] = map[string]any{"hook": src.Hook, "tool": src.Tool}
			}
			findings = append(findings, map[string]any{
				"param":   name,
				"kind":    tok.Kind,
				"value":   tok.Value,
				"sources": sources,
			})
		}
	}
	return findings
}

// checkTask validates an on_task declaration before policy sees it. A scope
// needs a session to belong to, must parse, and is declared once: the scope a
// session starts with holds for its lifetime, and a new task needs a new
// session. Policy then decides whether the scope stays within global policy.
func (s *SessionStage) checkTask(rc *riskcontext.RiskContext) (hardBlock bool) {
	if rc.SessionID == "" {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:no_session"})
		return true
	}
	if !sessionIDPattern.MatchString(rc.SessionID) {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "validate:invalid_session_id"})
		return true
	}
	managed := rc.HookType == "on_session_start"
	if _, err := declaredScope(rc.Payload, managed); err != nil {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:invalid_scope"})
		return true
	}
	key := rc.SessionID
	if managed {
		key = managedSessionKey(key)
	}
	if sess := s.store.Get(key); sess != nil {
		if managed || sess.Task != nil {
			rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:already_declared"})
			return true
		}
		rc.State = sess.View()
	}
	return false
}

func declaredScope(payload any, managed bool) (*state.TaskScope, error) {
	if m, ok := payload.(map[string]any); managed && ok && len(m) == 0 {
		return nil, nil
	}
	return state.ParseTaskScope(payload)
}

// Managed and legacy clients must never update each other's state.
func managedSessionKey(id string) string { return "\x00" + id }

// Record commits session state before the transport sends a decision.
func (s *SessionStage) Record(rc *riskcontext.RiskContext, result *Result) {
	if !sessionIDPattern.MatchString(rc.SessionID) {
		return
	}

	switch {
	case rc.HookType == "on_session_start":
		if result.Decision != decision.Allow {
			return
		}
		if !result.policyAllowed {
			blockUnavailable(result)
			return
		}
		scope, err := declaredScope(rc.Payload, true)
		if err != nil {
			blockUnavailable(result)
			return
		}
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			blockUnavailable(result)
			return
		}
		handle := hex.EncodeToString(generation[:])
		if !s.store.Create(managedSessionKey(rc.SessionID), handle, func(sess *state.Session) {
			sess.Requests++
			applyScope(sess, scope)
		}) {
			blockUnavailable(result)
			return
		}
		result.SessionHandle = handle
	case rc.SessionHandle != "":
		if !s.store.UpdateExisting(managedSessionKey(rc.SessionID), rc.SessionHandle, func(sess *state.Session) {
			recordSession(sess, rc, result.Decision)
		}) {
			blockUnavailable(result)
		}
	default:
		s.store.Update(rc.SessionID, func(sess *state.Session) {
			recordSession(sess, rc, result.Decision)
		})
	}
}

func blockUnavailable(result *Result) {
	result.Decision = decision.Block
	result.BlockedAt = "session"
	result.SanitisedPayload = nil
	result.SessionUnavailable = true
}

func applyScope(sess *state.Session, scope *state.TaskScope) {
	if scope == nil {
		return
	}
	sess.Task = scope
	for _, v := range scope.TrustedValues {
		for _, tok := range taint.Extract(v) {
			sess.AddTrusted(tok.Key())
		}
	}
}

func recordSession(sess *state.Session, rc *riskcontext.RiskContext, d byte) {
	sess.Requests++
	if d == decision.Block {
		sess.Blocked++
		return
	}
	switch rc.HookType {
	case "on_task":
		if d == decision.Allow && sess.Task == nil {
			if scope, err := state.ParseTaskScope(rc.Payload); err == nil {
				applyScope(sess, scope)
			}
		}
	case "on_prompt":
		if text, ok := rc.Payload.(string); ok {
			for _, tok := range taint.Extract(text) {
				sess.AddTrusted(tok.Key())
			}
		}
	case "on_context", "on_tool_result":
		// A SANITISE may retain values from the original content.
		text, tool := untrustedText(rc)
		src := state.TaintSource{Hook: rc.HookType, Tool: tool}
		for _, tok := range taint.Extract(text) {
			sess.AddUntrusted(tok.Key(), src)
		}
	}
}

// untrustedText returns the content of an on_context or on_tool_result
// request, and the producing tool for on_tool_result.
func untrustedText(rc *riskcontext.RiskContext) (text, tool string) {
	switch p := rc.Payload.(type) {
	case string:
		return p, ""
	case map[string]any:
		if rc.HookType == "on_tool_result" {
			text, _ = p["result"].(string)
			tool, _ = p["tool"].(string)
			return text, tool
		}
		text, _ = p["content"].(string)
	}
	return text, ""
}
