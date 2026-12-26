// session.go — the session stage.
// Runs after validate. For a request that names a session, it loads the
// session's state into rc.State so policies can read it as input.state, and
// after the decision it records the request in the session. A request with no
// session_id is evaluated on its own, exactly as before sessions existed.
package pipeline

import (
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
	if rc.HookType == "on_task" {
		return s.checkTask(rc)
	}
	if rc.HookType == "on_subagent" {
		return s.checkSubagent(rc)
	}
	if rc.SessionID == "" {
		return false
	}
	if !sessionIDPattern.MatchString(rc.SessionID) {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "validate:invalid_session_id"})
		return true
	}
	// The store's lock is shared by every session, so the call's values are
	// extracted before it is taken and only looked up under it.
	var args []argTokens
	if rc.HookType == "on_tool_call" {
		args = argumentTokens(rc.Payload)
	}
	var tainted bool
	s.store.Read(rc.SessionID, func(sess *state.Session) {
		view := sess.View()
		if findings := taintFindings(args, sess); len(findings) > 0 {
			// Policy decides from the findings; the signal is for the
			// decision log and per-hook attribution.
			view["taint"] = findings
			tainted = true
		}
		rc.State = view
	})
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
	if _, err := state.ParseTaskScope(rc.Payload); err != nil {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:invalid_scope"})
		return true
	}
	var delegated, declared bool
	s.store.Read(rc.SessionID, func(sess *state.Session) {
		if sess.Parent != "" {
			delegated = true
			return
		}
		if sess.Task != nil {
			declared = true
			return
		}
		rc.State = sess.View()
	})
	if delegated {
		// A delegated session's scope comes from its parent's on_subagent, so
		// it cannot be declared or widened here.
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:delegated_session"})
		return true
	}
	if declared {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "task:already_declared"})
		return true
	}
	return false
}

// checkSubagent validates an on_subagent delegation before policy sees it. A
// delegation comes from a session, must parse, must name a new child session,
// and may not bound an argument its parent already bounds. Policy then decides
// whether the sub-agent and its tools are permitted, reading the parent's
// state.
func (s *SessionStage) checkSubagent(rc *riskcontext.RiskContext) (hardBlock bool) {
	if rc.SessionID == "" {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "subagent:no_session"})
		return true
	}
	if !sessionIDPattern.MatchString(rc.SessionID) {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "validate:invalid_session_id"})
		return true
	}
	d, err := state.ParseDelegation(rc.Payload)
	if err != nil || d.ChildSessionID == rc.SessionID {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "subagent:invalid_payload"})
		return true
	}
	var view map[string]any
	var scopeErr error
	if !s.store.Read(rc.SessionID, func(parent *state.Session) {
		_, scopeErr = state.ChildScope(parent.Task, d)
		view = parent.View()
	}) {
		_, scopeErr = state.ChildScope(nil, d)
	}
	if scopeErr != nil {
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "subagent:invalid_payload"})
		return true
	}
	if s.store.Read(d.ChildSessionID, func(*state.Session) {}) {
		// Delegating into an existing session would mix the parent's taint
		// into someone else's state, or reset a child that already ran.
		rc.Signals = append(rc.Signals, riskcontext.Signal{Category: "subagent:session_exists"})
		return true
	}
	if view != nil {
		rc.State = view
	}
	return false
}

// Record updates the session after a decision. The pipeline calls it once per
// request that reached policy evaluation. An allowed on_task stores the scope;
// if two declarations race, the first to be recorded wins. An allowed
// on_subagent also creates the child session.
//
// What to record is worked out before the store's lock is taken: extracting
// the values in a large tool result takes far longer than storing them, and
// the lock is shared by every session.
func (s *SessionStage) Record(rc *riskcontext.RiskContext, d byte) {
	if rc.SessionID == "" || !sessionIDPattern.MatchString(rc.SessionID) {
		return
	}
	var rec record
	if d != decision.Block {
		rec = newRecord(rc, d)
	}
	s.store.Update(rc.SessionID, func(sess *state.Session) {
		sess.Requests++
		if d == decision.Block {
			// The agent never sees blocked content, and values in a blocked
			// request are never trusted.
			sess.Blocked++
			return
		}
		rec.apply(sess)
	})
	if rc.HookType == "on_subagent" && d == decision.Allow {
		s.delegate(rc)
	}
}

// delegate creates the child session of an allowed on_subagent request from a
// snapshot of the parent taken after the request was counted. The child is
// written only if nothing has been recorded under its ID: if two requests race
// for one child ID, the first wins and the other changes nothing.
func (s *SessionStage) delegate(rc *riskcontext.RiskContext) {
	d, err := state.ParseDelegation(rc.Payload)
	if err != nil {
		return
	}
	parent := s.store.Get(rc.SessionID)
	if parent == nil {
		// The store keeps no state (the stateless store), so there is no
		// session to derive a child from.
		return
	}
	scope, err := state.ChildScope(parent.Task, d)
	if err != nil {
		return
	}
	keys := tokenKeys(d.Task)
	s.store.Update(d.ChildSessionID, func(child *state.Session) {
		if child.Fresh() {
			child.Inherit(parent, scope, keys)
		}
	})
}

// record is what one request that was not blocked adds to its session.
type record struct {
	// scope is an allowed on_task's declaration; trusted then holds its
	// trusted_values.
	scope *state.TaskScope
	// trusted holds the token keys of values the user or developer vouches for.
	trusted []string
	// prompt holds the token keys of an on_prompt text. Whether they are
	// trusted depends on the session, so apply decides.
	prompt []string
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
		r.scope = scope
		for _, v := range scope.TrustedValues {
			r.trusted = append(r.trusted, tokenKeys(v)...)
		}
	case "on_prompt":
		if text, ok := rc.Payload.(string); ok {
			r.prompt = tokenKeys(text)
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
	for _, key := range r.prompt {
		if sess.Parent != "" {
			// In a delegated session the prompt was written by the
			// delegating agent, not typed by a user, so it vouches for
			// nothing. Its values are untrusted unless the parent vouched
			// for them (inherited into Trusted).
			sess.AddUntrusted(key, state.TaintSource{Hook: "on_prompt"})
			continue
		}
		// The user's own request: values in it are the user's to direct.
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
