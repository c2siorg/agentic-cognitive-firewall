package state

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDelegation_AcceptsAMinimalAndAScopedDelegation(t *testing.T) {
	d, err := ParseDelegation(map[string]any{"agent": "payments", "task": "Pay the bill.", "child_session_id": "c1"})
	if err != nil {
		t.Fatalf("ParseDelegation: %v", err)
	}
	if d.Agent != "payments" || d.Task != "Pay the bill." || d.ChildSessionID != "c1" || d.Scope != nil {
		t.Errorf("delegation = %+v", d)
	}

	d, err = ParseDelegation(map[string]any{
		"agent": "payments", "task": "", "child_session_id": "c1",
		"scope": map[string]any{"allowed_tools": []any{"send_money"}},
	})
	if err != nil {
		t.Fatalf("ParseDelegation with scope: %v", err)
	}
	if d.Scope == nil || !reflect.DeepEqual(d.Scope.AllowedTools, []string{"send_money"}) {
		t.Errorf("scope = %+v", d.Scope)
	}
}

func TestParseDelegation_Rejects(t *testing.T) {
	ok := func() map[string]any {
		return map[string]any{"agent": "payments", "task": "t", "child_session_id": "c1"}
	}
	with := func(k string, v any) map[string]any {
		m := ok()
		m[k] = v
		return m
	}
	without := func(k string) map[string]any {
		m := ok()
		delete(m, k)
		return m
	}
	cases := map[string]any{
		"not an object":          []any{"payments"},
		"unknown field":          with("parent", "p"),
		"no agent":               without("agent"),
		"empty agent":            with("agent", ""),
		"long agent":             with("agent", strings.Repeat("a", maxAgentNameLen+1)),
		"no task":                without("task"),
		"task not a string":      with("task", 3.0),
		"huge task":              with("task", strings.Repeat("a", maxTaskLen+1)),
		"no child":               without("child_session_id"),
		"bad child":              with("child_session_id", "a b"),
		"scope not an object":    with("scope", "send_money"),
		"scope without tools":    with("scope", map[string]any{}),
		"scope trusting a value": with("scope", map[string]any{"allowed_tools": []any{"send_money"}, "trusted_values": []any{"x"}}),
	}
	for name, payload := range cases {
		if _, err := ParseDelegation(payload); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func maxOf(f float64) *float64 { return &f }

func TestChildScope(t *testing.T) {
	parent := &TaskScope{
		AllowedTools: []string{"read_file", "send_money"},
		ToolConstraints: map[string]map[string]ParamRule{
			"send_money": {"amount": {Max: maxOf(100)}},
		},
	}

	got, err := ChildScope(parent, &Delegation{})
	if err != nil || !reflect.DeepEqual(got, parent.clone()) {
		t.Errorf("no delegated scope: got %+v, %v; want the parent's", got, err)
	}
	got.AllowedTools[0] = "changed"
	if parent.AllowedTools[0] != "read_file" {
		t.Error("the child's scope shares memory with the parent's")
	}

	got, err = ChildScope(parent, &Delegation{Scope: &TaskScope{
		AllowedTools: []string{"send_money"},
		ToolConstraints: map[string]map[string]ParamRule{
			"send_money": {"recipient": {Allowed: []any{"GB29"}}},
		},
	}})
	if err != nil {
		t.Fatalf("ChildScope: %v", err)
	}
	rules := got.ToolConstraints["send_money"]
	if rules["amount"].Max == nil || *rules["amount"].Max != 100 || !reflect.DeepEqual(rules["recipient"].Allowed, []any{"GB29"}) {
		t.Errorf("merged rules = %+v; want the parent's amount bound and the child's recipient rule", rules)
	}

	if _, err := ChildScope(parent, &Delegation{Scope: &TaskScope{
		AllowedTools:    []string{"send_money"},
		ToolConstraints: map[string]map[string]ParamRule{"send_money": {"amount": {Max: maxOf(1000)}}},
	}}); err == nil {
		t.Error("a child rule on an argument the parent bounds was accepted")
	}

	got, err = ChildScope(nil, &Delegation{})
	if err != nil || got != nil {
		t.Errorf("no scope anywhere: got %+v, %v; want nil", got, err)
	}
}

func TestInherit(t *testing.T) {
	parent := &Session{ID: "orch"}
	parent.AddUntrusted("iban:attacker", TaintSource{Hook: "on_tool_result", Tool: "read_file"})
	parent.AddUntrusted("iban:payee", TaintSource{Hook: "on_tool_result", Tool: "payments_api"})
	parent.AddTrusted("iban:user")
	scope := &TaskScope{AllowedTools: []string{"send_money"}}

	child := &Session{ID: "child"}
	if !child.Fresh() {
		t.Fatal("a new session is not fresh")
	}
	child.Inherit(parent, scope, []string{"iban:attacker", "iban:user", "iban:invented"})

	if child.Parent != "orch" || child.Task != scope {
		t.Errorf("parent = %q, task = %+v", child.Parent, child.Task)
	}
	if got := child.Untrusted["iban:payee"]; !reflect.DeepEqual(got, []TaintSource{{Hook: "on_tool_result", Tool: "payments_api"}}) {
		t.Errorf("payee sources = %v; want the parent's, tool kept", got)
	}
	if got := child.Untrusted["iban:attacker"]; len(got) != 1 {
		t.Errorf("attacker sources = %v; the task repeating a known value must not add a source", got)
	}
	if !child.Trusted["iban:user"] {
		t.Error("a value the parent trusted is not trusted in the child")
	}
	if _, untrusted := child.Untrusted["iban:user"]; untrusted {
		t.Error("a value the parent trusted was tainted by appearing in the task")
	}
	if got := child.Untrusted["iban:invented"]; !reflect.DeepEqual(got, []TaintSource{{Hook: "on_subagent"}}) {
		t.Errorf("a value first seen in the task = %v; want untrusted from on_subagent", got)
	}
	if child.Fresh() {
		t.Error("a child session is still fresh")
	}
	if v := child.View(); v["parent"] != "orch" {
		t.Errorf("view parent = %v", v["parent"])
	}
}

func TestInherit_CarriesTaintOverflow(t *testing.T) {
	parent := &Session{ID: "orch", TaintOverflow: true}
	child := &Session{ID: "child"}
	child.Inherit(parent, nil, nil)
	if !child.TaintOverflow {
		t.Error("the parent's taint overflow did not reach the child")
	}
}

func TestClone_CopiesParent(t *testing.T) {
	s := &Session{ID: "child", Parent: "orch"}
	if s.Clone().Parent != "orch" {
		t.Error("Clone dropped Parent")
	}
}
