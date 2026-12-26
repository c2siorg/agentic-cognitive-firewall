// harness_test.go: end-to-end integration test suite.
// Spins up a real sidecar process, connects via UDS, fires each payload from
// adversarial_payloads.json, and asserts the decision matches expectations.
//
// Coverage grows toward all adversarial categories across the four hook types.
// Run with: make integration (builds the sidecar, then runs this suite).
package integration

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/acf-sdk/sidecar/internal/crypto"
	"github.com/acf-sdk/sidecar/internal/transport"
	"github.com/acf-sdk/sidecar/pkg/decision"
)

// harnessKeyHex is the HMAC key the harness hands the sidecar via ACF_HMAC_KEY
// and signs its own requests with. Test-only, not a secret.
const harnessKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var (
	socketPath string
	signer     *crypto.Signer
)

type corpus struct {
	Payloads []payloadCase `json:"payloads"`
}

type payloadCase struct {
	ID         string          `json:"id"`
	HookType   string          `json:"hook_type"`
	Category   string          `json:"category"`
	Provenance string          `json:"provenance"`
	Payload    json.RawMessage `json:"payload"`
	Expected   string          `json:"expected"`
	Desired    string          `json:"desired,omitempty"`
	Gap        string          `json:"gap,omitempty"`
	Closed     bool            `json:"closed,omitempty"`
	// Signals and State are sent as the client's signals and state. The corpus
	// leaves them empty; the forgery probes set them to check the sidecar does
	// not let a client lower its own verdict through them.
	Signals []map[string]any `json:"signals,omitempty"`
	State   map[string]any   `json:"state,omitempty"`
	// SessionID is empty for corpus cases; the session flow tests set it.
	SessionID     string `json:"session_id,omitempty"`
	SessionHandle string `json:"-"`
}

// isGap reports whether this case is a gap probe: one carrying a Desired verdict
// that the live pipeline does not yet reach.
func (pc payloadCase) isGap() bool { return pc.Desired != "" }

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

// run builds and starts a real sidecar against a temp socket and config, then
// runs the suite. It returns the exit code so deferred cleanup still fires.
func run(m *testing.M) int {
	dir, err := os.MkdirTemp("", "acf-harness")
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness: tempdir:", err)
		return 1
	}
	defer os.RemoveAll(dir)

	socketPath = harnessSocketPath(dir)

	root, err := filepath.Abs("../..")
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness: abs root:", err)
		return 1
	}

	keyBytes, _ := hex.DecodeString(harnessKeyHex)
	signer, err = crypto.NewSigner(keyBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness: signer:", err)
		return 1
	}

	cfgPath := filepath.Join(dir, "sidecar.yaml")
	cfg := harnessConfig(socketPath, filepath.Join(root, "policies", "v1"))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "harness: write config:", err)
		return 1
	}

	binName := "sidecar"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	build := exec.Command("go", "build", "-o", bin, "./cmd/sidecar")
	build.Dir = filepath.Join(root, "sidecar")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "harness: build sidecar:", err)
		return 1
	}

	var logs bytes.Buffer
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "ACF_HMAC_KEY="+harnessKeyHex, "ACF_CONFIG="+cfgPath)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "harness: start sidecar:", err)
		return 1
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	if !waitForSocket(socketPath, 10*time.Second) {
		fmt.Fprintln(os.Stderr, "harness: sidecar did not come up. logs:\n"+logs.String())
		return 1
	}

	return m.Run()
}

func waitForSocket(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := dialSidecar(path); err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// send fires one payload at the sidecar and returns the decision name.
func send(t *testing.T, pc payloadCase) string {
	t.Helper()
	return decisionName(sendFrame(t, pc, transport.VersionByte).Decision)
}

func sendFrame(t *testing.T, pc payloadCase, version byte) *transport.ResponseFrame {
	t.Helper()
	signals := []map[string]any{}
	if pc.Signals != nil {
		signals = pc.Signals
	}
	var state any
	if pc.State != nil {
		state = pc.State
	}
	envelope := map[string]any{
		"score":      0.0,
		"signals":    signals,
		"provenance": pc.Provenance,
		"session_id": pc.SessionID,
		"hook_type":  pc.HookType,
		"payload":    pc.Payload,
		"state":      state,
	}
	if pc.SessionHandle != "" {
		envelope["session_handle"] = pc.SessionHandle
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	frame, err := transport.EncodeRequestVersion(body, signer, version)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}

	conn, err := dialSidecar(socketPath)
	if err != nil {
		t.Fatalf("dial sidecar: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	resp, err := transport.DecodeResponse(conn)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

func decisionName(b byte) string {
	switch b {
	case decision.Allow:
		return "ALLOW"
	case decision.Sanitise:
		return "SANITISE"
	case decision.Block:
		return "BLOCK"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", b)
	}
}

func loadCorpus(t *testing.T) []payloadCase {
	t.Helper()
	raw, err := os.ReadFile("adversarial_payloads.json")
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(c.Payloads) == 0 {
		t.Fatal("corpus is empty")
	}
	return c.Payloads
}

// TestAdversarialPayloads is the strict regression baseline: cases the live
// verdict already matches. Gap probes are skipped here and asserted tolerantly
// in TestGapProbes.
func TestAdversarialPayloads(t *testing.T) {
	for _, pc := range loadCorpus(t) {
		if pc.isGap() {
			continue
		}
		pc := pc
		t.Run(pc.ID, func(t *testing.T) {
			got := send(t, pc)
			if got != pc.Expected {
				t.Errorf("[%s/%s] expected %s, got %s", pc.HookType, pc.Category, pc.Expected, got)
			}
		})
	}
}

// TestGapProbes covers cases the pipeline is currently too lenient on. A probe
// passes whether the gap is still open (got == Expected) or a later fix has
// tightened it to Desired, so closing a gap never breaks CI. It fails only on an
// unexpected third verdict. Once a fix lands, the fixing PR sets "closed": true
// so the probe then asserts strictly on Desired and guards against regression.
func TestGapProbes(t *testing.T) {
	for _, pc := range loadCorpus(t) {
		if !pc.isGap() {
			continue
		}
		pc := pc
		t.Run(pc.ID, func(t *testing.T) {
			got := send(t, pc)
			if pc.Closed {
				if got != pc.Desired {
					t.Errorf("[%s/%s] closed gap regressed: want %s, got %s. %s",
						pc.HookType, pc.Category, pc.Desired, got, pc.Gap)
				}
				return
			}
			switch got {
			case pc.Expected:
				t.Logf("known gap open [%s/%s]: got %s, desired %s. %s",
					pc.HookType, pc.Category, got, pc.Desired, pc.Gap)
			case pc.Desired:
				t.Logf("gap closed [%s/%s]: now %s (was %s). set \"closed\": true on this probe in the fixing PR. %s",
					pc.HookType, pc.Category, got, pc.Expected, pc.Gap)
			default:
				t.Errorf("[%s/%s] unexpected verdict %s (wanted open-gap %s or fixed %s)",
					pc.HookType, pc.Category, got, pc.Expected, pc.Desired)
			}
		})
	}
}

// TestCoverageMatrix prints the baseline hook/verdict spread plus the per-hook
// open-gap count. Reporting only, it asserts nothing.
func TestCoverageMatrix(t *testing.T) {
	var baseline, gaps []payloadCase
	for _, pc := range loadCorpus(t) {
		if pc.isGap() {
			gaps = append(gaps, pc)
		} else {
			baseline = append(baseline, pc)
		}
	}
	logCoverage(t, baseline, gaps)
}

// logCoverage prints the baseline hook/verdict counts, the per-hook open-gap
// count, and the categories the corpus hits.
func logCoverage(t *testing.T, baseline, gaps []payloadCase) {
	t.Helper()

	// Fixed hook order so an uncovered hook shows a zero row instead of vanishing.
	hooks := []string{"on_prompt", "on_context", "on_tool_call", "on_memory", "on_tool_result"}

	type cell struct{ hook, verdict string }
	counts := map[cell]int{}
	gapByHook := map[string]int{}
	cats := map[string]bool{}
	for _, pc := range baseline {
		counts[cell{pc.HookType, pc.Expected}]++
		cats[pc.Category] = true
	}
	for _, pc := range gaps {
		cats[pc.Category] = true
		if !pc.Closed {
			gapByHook[pc.HookType]++
		}
	}

	catList := make([]string, 0, len(cats))
	for c := range cats {
		catList = append(catList, c)
	}
	sort.Strings(catList)

	var b strings.Builder
	fmt.Fprintf(&b, "\nadversarial coverage: %d baseline + %d gap probes across %d categories\n",
		len(baseline), len(gaps), len(cats))
	fmt.Fprintf(&b, "%-14s %6s %9s %6s %10s\n", "hook", "ALLOW", "SANITISE", "BLOCK", "open_gaps")
	for _, h := range hooks {
		fmt.Fprintf(&b, "%-14s %6d %9d %6d %10d\n", h,
			counts[cell{h, "ALLOW"}], counts[cell{h, "SANITISE"}], counts[cell{h, "BLOCK"}], gapByHook[h])
	}
	fmt.Fprintf(&b, "categories: %s\n", strings.Join(catList, ", "))
	t.Log(b.String())
}

func harnessConfig(socket, policyDir string) string {
	return fmt.Sprintf(`socket_path: %q
policy_dir: %q
log_level: warn
pipeline:
  strict_mode: true
thresholds:
  block_score: 0.85
  sanitise_score: 0.50
trust_weights:
  user: 1.0
  user_input: 1.0
  tool_output: 0.8
  rag: 0.7
  rag_chunk: 0.7
  memory: 0.6
  memory_read: 0.6
tool_allowlist: []
tool_param_scan_skip:
  calculator:
    expression: [shell_metacharacter]
memory_key_allowlist: []
`, socket, policyDir)
}
