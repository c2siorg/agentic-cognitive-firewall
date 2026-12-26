package policy

import "testing"

func TestIsConfirmable(t *testing.T) {
	taint := []BlockReason{{Code: "argument_taint"}}
	cases := []struct {
		name    string
		hook    string
		session string
		reasons []BlockReason
		want    bool
	}{
		{"taint on a confirmable hook in a session", "on_tool_call", "s1", taint, true},
		{"no session", "on_tool_call", "", taint, false},
		{"no reasons", "on_tool_call", "s1", nil, false},
		{"taint alongside another reason", "on_tool_call", "s1", []BlockReason{{Code: "argument_taint"}, {Code: "constraint_violation"}}, false},
		{"other reason only", "on_tool_call", "s1", []BlockReason{{Code: "outside_task_scope"}}, false},
		{"hook not registered as confirmable", "on_prompt", "s1", taint, false},
		{"unregistered hook", "on_unknown", "s1", taint, false},
	}
	for _, c := range cases {
		if got := IsConfirmable(c.hook, c.session, c.reasons); got != c.want {
			t.Errorf("%s: IsConfirmable(%q, %q, %v) = %v, want %v", c.name, c.hook, c.session, c.reasons, got, c.want)
		}
	}
}
