package state

import (
	"errors"
	"fmt"
	"regexp"
)

// Limits on a delegation, so one cannot make the sidecar hold unbounded data.
const (
	maxAgentNameLen = 128
	maxTaskLen      = 64 * 1024
)

var childSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Delegation is an on_subagent request: a session hands a task to a sub-agent,
// which runs in a new session the sidecar derives from the delegating one.
type Delegation struct {
	// Agent names the sub-agent, for policy and for the audit log.
	Agent string
	// Task is the text the sub-agent is given. A model usually wrote it.
	Task string
	// ChildSessionID is the session the sub-agent's hook calls will use.
	ChildSessionID string
	// Scope narrows the child's tools and their arguments, or is nil to give
	// the child the parent's scope.
	Scope *TaskScope
}

// ParseDelegation validates an on_subagent payload:
//
//	{"agent": "...", "task": "...", "child_session_id": "...", "scope": {...}}
//
// scope is optional and has the shape of an on_task declaration, except that
// it may not carry trusted_values: a child trusts only what its parent trusts.
func ParseDelegation(payload any) (*Delegation, error) {
	m, ok := payload.(map[string]any)
	if !ok {
		return nil, errors.New("delegation must be an object")
	}
	for k := range m {
		switch k {
		case "agent", "task", "child_session_id", "scope":
		default:
			return nil, fmt.Errorf("unknown delegation field %q", k)
		}
	}
	agent, ok := m["agent"].(string)
	if !ok || agent == "" || len(agent) > maxAgentNameLen {
		return nil, fmt.Errorf("agent must be a non-empty string of at most %d bytes", maxAgentNameLen)
	}
	task, ok := m["task"].(string)
	if !ok || len(task) > maxTaskLen {
		return nil, fmt.Errorf("task must be a string of at most %d bytes", maxTaskLen)
	}
	child, ok := m["child_session_id"].(string)
	if !ok || !childSessionIDPattern.MatchString(child) {
		return nil, errors.New("child_session_id must be 1-128 characters from A-Z a-z 0-9 . _ : -")
	}
	d := &Delegation{Agent: agent, Task: task, ChildSessionID: child}

	raw, present := m["scope"]
	if !present || raw == nil {
		return d, nil
	}
	if sm, ok := raw.(map[string]any); ok {
		if _, has := sm["trusted_values"]; has {
			return nil, errors.New("a delegated scope cannot declare trusted_values")
		}
	}
	scope, err := ParseTaskScope(raw)
	if err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	d.Scope = scope
	return d, nil
}

// ChildScope is the scope a child session gets: the parent's scope when the
// delegation declares none, otherwise the delegation's tools with the parent's
// argument rules for those tools plus the delegation's own. A delegation may
// not set a rule on an argument the parent already bounds, since one argument
// holds one rule; it returns an error then. Whether the tools stay within the
// parent's is for policy to decide (subagent.rego).
func ChildScope(parent *TaskScope, d *Delegation) (*TaskScope, error) {
	if d.Scope == nil {
		return parent.clone(), nil
	}
	child := d.Scope.clone()
	if parent == nil || len(parent.ToolConstraints) == 0 {
		return child, nil
	}
	if child.ToolConstraints == nil {
		child.ToolConstraints = map[string]map[string]ParamRule{}
	}
	inherited := parent.clone().ToolConstraints
	for _, tool := range child.AllowedTools {
		rules, ok := inherited[tool]
		if !ok {
			continue
		}
		if child.ToolConstraints[tool] == nil {
			child.ToolConstraints[tool] = map[string]ParamRule{}
		}
		for param, rule := range rules {
			if _, clash := child.ToolConstraints[tool][param]; clash {
				return nil, fmt.Errorf("scope bounds %s.%s, which the parent already bounds", tool, param)
			}
			child.ToolConstraints[tool][param] = rule
		}
	}
	return child, nil
}

// Fresh reports whether nothing has been recorded in the session yet, so a
// delegation may make it a child session.
func (s *Session) Fresh() bool {
	return s.Parent == "" && s.Requests == 0 && s.Task == nil &&
		len(s.Untrusted) == 0 && len(s.Trusted) == 0 && !s.TaintOverflow
}

// Inherit makes s the child session of a delegation from parent. The child
// starts knowing what the parent knew: every value the parent read in
// untrusted content, with the same sources (so trusted_tools still applies),
// and every value the parent vouched for. taskKeys are the token keys of the
// values in the delegated task; one that the parent neither read nor vouched
// for was put there by whoever wrote the task, so the child treats it as
// untrusted. A parent past its taint cap passes that on, so the child fails
// closed on values it cannot vouch for.
func (s *Session) Inherit(parent *Session, scope *TaskScope, taskKeys []string) {
	s.Parent = parent.ID
	s.Task = scope
	for key, srcs := range parent.Untrusted {
		for _, src := range srcs {
			s.AddUntrusted(key, src)
		}
	}
	for key := range parent.Trusted {
		s.AddTrusted(key)
	}
	for _, key := range taskKeys {
		if parent.Trusted[key] {
			continue
		}
		if _, known := parent.Untrusted[key]; known {
			continue
		}
		s.AddUntrusted(key, TaintSource{Hook: "on_subagent"})
	}
	if parent.TaintOverflow {
		s.TaintOverflow = true
	}
}
