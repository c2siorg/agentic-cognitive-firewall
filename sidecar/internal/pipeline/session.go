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
	// The store's lock is shared by every session, so the call's values are
	// extracted before it is taken and only looked up under it.
	var args []argTokens
	if rc.HookType == "on_tool_call" {
		args = argumentTokens(rc.Payload)
	}
	var tainted, replaced bool
	found := s.store.Read(key, func(sess *state.Session) {
		if rc.SessionHandle != "" && sess.Handle != rc.SessionHandle {
			replaced = true
			return
		}
		view := sess.View()
		if findings := taintFindings(args, sess); len(findings) > 0 {
			// Policy decides from the findings; the signal is for the
			// decision log and per-hook attribution.
			view["taint"] = findings
			tainted = true
		}
		rc.State = view
	})
	if rc.SessionHandle != "" && (!found || replaced) {
		rc.SessionUnavailable = true
		return true
	}
	if tainted {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "taint:untrusted_argument"})
	}
	return false
}

// argTokens holds the values extracted from one tool-call argument.
type argTokens struct {
	param  string
	tokens []taint.Token
}

// argumentTokens extracts the values in a tool call's arguments, in argument
// name order. It needs no session state.
func argumentTokens(payload any) []argTokens {
	m, _ := payload.(map[string]any)
	params, _ := m["params"].(map[string]any)
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []argTokens
	for _, name := range names {
		if toks := taint.Extract(flattenValue(params[name])); len(toks) > 0 {
			out = append(out, argTokens{param: name, tokens: toks})
		}
	}
	return out
}

// taintFindings lists the argument values that the session read in untrusted
// content and nobody vouched for. Each finding names the argument, the value
// and every source it was read from. Once the session has stopped tracking new
// values (TaintOverflow), an argument value it does not know is reported with
// an "overflow" source, so policy fails closed rather than trusting a value it
// can no longer vouch for. It runs under the store's lock and copies what it
// returns, so the findings share nothing with the session.
func taintFindings(args []argTokens, sess *state.Session) []any {
	if len(sess.Untrusted) == 0 && !sess.TaintOverflow {
		return nil
	}
	var findings []any
	for _, arg := range args {
		for _, tok := range arg.tokens {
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
				"param":   arg.param,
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
	var declared bool
	s.store.Read(key, func(sess *state.Session) {
		if managed || sess.Task != nil {
			declared = true
			return
		}
		rc.State = sess.View()
	})
	if declared {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:already_declared"})
		return true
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
//
// What to record is worked out before the store's lock is taken: extracting
// the values in a large tool result takes far longer than storing them, and
// the lock is shared by every session.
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
		rec := scopeRecord(scope)
		if !s.store.Create(managedSessionKey(rc.SessionID), handle, func(sess *state.Session) {
			sess.Requests++
			rec.apply(sess)
		}) {
			blockUnavailable(result)
			return
		}
		result.SessionHandle = handle
	case rc.SessionHandle != "":
		update := sessionUpdate(rc, result.Decision)
		if !s.store.UpdateExisting(managedSessionKey(rc.SessionID), rc.SessionHandle, update) {
			blockUnavailable(result)
		}
	default:
		update := sessionUpdate(rc, result.Decision)
		s.store.Update(rc.SessionID, update)
	}
}

func blockUnavailable(result *Result) {
	result.Decision = decision.Block
	result.BlockedAt = "session"
	result.SanitisedPayload = nil
	result.SessionUnavailable = true
}

// sessionUpdate works out what a decided request adds to its session and
// returns the function that stores it, for the store to run under its lock.
func sessionUpdate(rc *riskcontext.RiskContext, d byte) func(*state.Session) {
	var rec record
	if d != decision.Block {
		rec = newRecord(rc, d)
	}
	return func(sess *state.Session) {
		sess.Requests++
		if d == decision.Block {
			// The agent never sees blocked content, and values in a blocked
			// request are never trusted.
			sess.Blocked++
			return
		}
		rec.apply(sess)
	}
}

// record is what one request that was not blocked adds to its session.
type record struct {
	// scope is an allowed on_task's declaration; trusted then holds its
	// trusted_values.
	scope *state.TaskScope
	// trusted holds the token keys of values the user or developer vouches for.
	trusted []string
	// untrusted holds the token keys of values read in untrusted content, and
	// source says where they were read.
	untrusted []string
	source    state.TaintSource
}

func newRecord(rc *riskcontext.RiskContext, d byte) record {
	var r record
	switch rc.HookType {
	case "on_task":
		if d != decision.Allow {
			return r
		}
		scope, err := state.ParseTaskScope(rc.Payload)
		if err != nil {
			return r
		}
		return scopeRecord(scope)
	case "on_prompt":
		// The user's own request: values in it are the user's to direct.
		if text, ok := rc.Payload.(string); ok {
			r.trusted = tokenKeys(text)
		}
	case "on_context", "on_tool_result":
		// Content the agent is about to read. A SANITISE is recorded too:
		// the sanitised text may keep values, and over-tainting can only
		// block more, never less.
		text, tool := untrustedText(rc)
		r.untrusted = tokenKeys(text)
		r.source = state.TaintSource{Hook: rc.HookType, Tool: tool}
	}
	return r
}

// scopeRecord is the record of a declared task scope, or an empty record if
// the session was started without one.
func scopeRecord(scope *state.TaskScope) record {
	var r record
	if scope == nil {
		return r
	}
	r.scope = scope
	for _, v := range scope.TrustedValues {
		r.trusted = append(r.trusted, tokenKeys(v)...)
	}
	return r
}

// apply adds the record to the session. It runs under the store's lock.
func (r record) apply(sess *state.Session) {
	if r.scope != nil {
		if sess.Task != nil {
			return
		}
		sess.Task = r.scope
	}
	for _, key := range r.trusted {
		sess.AddTrusted(key)
	}
	for _, key := range r.untrusted {
		sess.AddUntrusted(key, r.source)
	}
}

// tokenKeys returns the keys of the values extracted from text.
func tokenKeys(text string) []string {
	toks := taint.Extract(text)
	if len(toks) == 0 {
		return nil
	}
	keys := make([]string, len(toks))
	for i, tok := range toks {
		keys[i] = tok.Key()
	}
	return keys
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
