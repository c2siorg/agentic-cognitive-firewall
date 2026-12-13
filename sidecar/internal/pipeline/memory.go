// memory.go — the memory stage.
// Runs after the session stage, for on_memory requests only. It does three
// things the rest of the pipeline cannot:
//
//   - On a write the policy admits, it issues a stamp for the value as stored
//     (the sanitised value on SANITISE) and returns it in the response body.
//     The stamp lists the values in the stored text that the writing session
//     had read in untrusted content.
//   - On a read, it verifies the stamp the client sends back against the key
//     and value, and sets input.integrity for policy. The client's own
//     "hmac_valid" claim is never read.
//   - After a read the policy admits, it records the stamped untrusted values
//     in the reading session, so a value an attacker planted in one session is
//     still untrusted when a later session reads it from memory. A read the
//     policy admits without a stamp (memory_unstamped: untrusted) taints every
//     value in it.
package pipeline

import (
	"encoding/json"
	"log"
	"time"

	"github.com/acf-sdk/sidecar/internal/memstamp"
	"github.com/acf-sdk/sidecar/internal/state"
	"github.com/acf-sdk/sidecar/internal/taint"
	"github.com/acf-sdk/sidecar/pkg/decision"
	"github.com/acf-sdk/sidecar/pkg/riskcontext"
)

// MemoryStage issues and verifies memory integrity stamps, and carries taint
// across memory. It is a Stage, a Recorder and a Responder.
type MemoryStage struct {
	stamper *memstamp.Stamper
	store   state.StateStore
	now     func() time.Time
}

// NewMemoryStage returns a MemoryStage that signs with stamper and reads and
// updates sessions in store, the same store the session stage uses.
func NewMemoryStage(stamper *memstamp.Stamper, store state.StateStore) *MemoryStage {
	return &MemoryStage{stamper: stamper, store: store, now: time.Now}
}

func (s *MemoryStage) Name() string { return "memory" }

// memoryRequest is the on_memory payload: {"key", "value", "op", "stamp"}.
type memoryRequest struct {
	key, value, op string
	stamp          any
	hasStamp       bool
}

func parseMemory(rc *riskcontext.RiskContext) (memoryRequest, bool) {
	if rc.HookType != "on_memory" {
		return memoryRequest{}, false
	}
	m, ok := rc.Payload.(map[string]any)
	if !ok {
		return memoryRequest{}, false
	}
	var r memoryRequest
	r.key, _ = m["key"].(string)
	r.value, _ = m["value"].(string)
	r.op, _ = m["op"].(string)
	r.stamp, r.hasStamp = m["stamp"]
	return r, true
}

// Run verifies the stamp on a memory read and sets rc.Integrity. It never
// hard-blocks: memory.rego decides from input.integrity.
func (s *MemoryStage) Run(rc *riskcontext.RiskContext) (hardBlock bool) {
	r, ok := parseMemory(rc)
	if !ok || r.op != "read" {
		return false
	}
	rc.Integrity, _ = s.verify(r)
	return false
}

// verify checks a read's stamp against its key and value. It returns the
// integrity facts policy sees and, for a valid stamp, its claims.
func (s *MemoryStage) verify(r memoryRequest) (map[string]any, *memstamp.Claims) {
	invalid := func(reason string) map[string]any {
		return map[string]any{"hmac_valid": false, "status": "invalid", "reason": reason}
	}
	if !r.hasStamp || r.stamp == nil || r.stamp == "" {
		return map[string]any{"hmac_valid": false, "status": "unstamped"}, nil
	}
	stamp, ok := r.stamp.(string)
	if !ok {
		return invalid("malformed"), nil
	}
	c, err := s.stamper.Verify(stamp)
	switch err {
	case nil:
	case memstamp.ErrUnknownKey:
		// A stamp from a key the sidecar no longer holds (a restart with no
		// ACF_MEMORY_KEY, or a retired key) vouches for nothing, but is no
		// evidence of tampering either: it reads as unstamped.
		return map[string]any{"hmac_valid": false, "status": "unstamped", "reason": "unknown_key"}, nil
	case memstamp.ErrBadMAC:
		return invalid("bad_signature"), nil
	default:
		return invalid("malformed"), nil
	}
	if c.Key != r.key {
		return invalid("key_mismatch"), nil
	}
	if c.Hash != memstamp.HashValue(r.value) {
		return invalid("value_mismatch"), nil
	}
	return map[string]any{"hmac_valid": true, "status": "valid"}, &c
}

// Record carries the provenance of a value read from memory into the reading
// session. Blocked reads record nothing: the agent never sees their value.
func (s *MemoryStage) Record(rc *riskcontext.RiskContext, d byte) {
	r, ok := parseMemory(rc)
	if !ok || r.op != "read" || d == decision.Block {
		return
	}
	if rc.SessionID == "" || !sessionIDPattern.MatchString(rc.SessionID) {
		return
	}
	integrity, claims := s.verify(r)
	allTainted := func(sess *state.Session) {
		src := state.TaintSource{Hook: "on_memory", Tool: r.key}
		for _, tok := range taint.Extract(r.value) {
			sess.AddUntrusted(tok.Key(), src)
		}
	}
	s.store.Update(rc.SessionID, func(sess *state.Session) {
		switch {
		case claims != nil && claims.AllUntrusted:
			allTainted(sess)
		case claims != nil:
			// The value keeps the sources it was read from when it was
			// written, so trusted_tools applies to it exactly as it did then.
			for _, v := range claims.Untrusted {
				for _, src := range v.Sources {
					sess.AddUntrusted(v.Token, state.TaintSource{Hook: src.Hook, Tool: src.Tool})
				}
			}
		case integrity["status"] == "unstamped":
			// Admitted without a stamp (memory_unstamped: untrusted): nothing
			// vouches for any value in it.
			allTainted(sess)
		}
	})
}

// Respond adds a stamp to the response of a memory write the policy admitted.
// The body becomes {"memory_stamp": ...} on ALLOW, and gains a memory_stamp
// next to "sanitised" on SANITISE, where the stamp covers the sanitised value.
func (s *MemoryStage) Respond(rc *riskcontext.RiskContext, d byte, body []byte) []byte {
	r, ok := parseMemory(rc)
	if !ok || r.op != "write" || d == decision.Block || r.key == "" {
		return body
	}
	if _, isString := rc.Payload.(map[string]any)["value"].(string); !isString {
		return body
	}
	stored := r.value
	out := map[string]any{}
	if d == decision.Sanitise {
		var san struct {
			Sanitised *string `json:"sanitised"`
		}
		if err := json.Unmarshal(body, &san); err != nil || san.Sanitised == nil {
			return body
		}
		stored = *san.Sanitised
		out["sanitised"] = stored
	}

	claims := memstamp.Claims{Key: r.key, Hash: memstamp.HashValue(stored), IssuedAt: s.now().Unix()}
	if rc.SessionID != "" && sessionIDPattern.MatchString(rc.SessionID) {
		if sess := s.store.Get(rc.SessionID); sess != nil {
			claims.Untrusted, claims.AllUntrusted = untrustedIn(stored, sess)
		}
	}
	stamp, err := s.stamper.Issue(claims)
	if err != nil {
		log.Printf("memory: could not issue stamp: %v", err)
		return body
	}
	out["memory_stamp"] = stamp
	b, err := json.Marshal(out)
	if err != nil {
		return body
	}
	return b
}

// untrustedIn lists the values in text the session read in untrusted content
// and nobody vouched for, the same set taintFindings checks a tool call
// against. It reports all=true when the list would be too long, or when a
// value is unknown to a session that has stopped tracking new values.
func untrustedIn(text string, sess *state.Session) (vals []memstamp.Value, all bool) {
	for _, tok := range taint.Extract(text) {
		key := tok.Key()
		if sess.Trusted[key] {
			continue
		}
		srcs, known := sess.Untrusted[key]
		if !known {
			if sess.TaintOverflow {
				return nil, true
			}
			continue
		}
		if len(vals) == memstamp.MaxValues {
			return nil, true
		}
		v := memstamp.Value{Token: key}
		for i, src := range srcs {
			if i == memstamp.MaxSources {
				break
			}
			v.Sources = append(v.Sources, memstamp.Source{Hook: src.Hook, Tool: src.Tool})
		}
		vals = append(vals, v)
	}
	return vals, false
}
