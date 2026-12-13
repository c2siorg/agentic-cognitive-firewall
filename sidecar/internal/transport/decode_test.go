package transport

import (
	"encoding/json"
	"testing"

	"github.com/acf-sdk/sidecar/pkg/riskcontext"
)

func TestDecodeRiskContext_KeepsLargeNumbersExact(t *testing.T) {
	var rc riskcontext.RiskContext
	body := `{"hook_type":"on_tool_call","session_id":"s1","payload":` +
		`{"name":"send_money","params":{"recipient":98765432101234567,"amount":12.5}}}`
	if err := decodeRiskContext([]byte(body), &rc); err != nil {
		t.Fatalf("decodeRiskContext: %v", err)
	}
	params := rc.Payload.(map[string]any)["params"].(map[string]any)
	if got, ok := params["recipient"].(json.Number); !ok || got.String() != "98765432101234567" {
		t.Errorf("recipient = %#v, want json.Number 98765432101234567", params["recipient"])
	}
	if got, ok := params["amount"].(json.Number); !ok || got.String() != "12.5" {
		t.Errorf("amount = %#v, want json.Number 12.5", params["amount"])
	}
	if rc.HookType != "on_tool_call" || rc.SessionID != "s1" {
		t.Errorf("envelope decoded wrongly: %+v", rc)
	}
}

func TestDecodeRiskContext_RejectsWhatUnmarshalRejects(t *testing.T) {
	for _, body := range []string{
		`{"hook_type":"on_prompt","payload":"hi"} {}`,
		`{"hook_type":"on_prompt","payload":"hi"}x`,
		`{"hook_type":"on_prompt"`,
		``,
	} {
		var rc riskcontext.RiskContext
		if err := decodeRiskContext([]byte(body), &rc); err == nil {
			t.Errorf("decodeRiskContext(%q) accepted malformed JSON", body)
		}
	}
}
