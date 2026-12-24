package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// backdate sets a file's mtime well into the past, as a cp -p / rsync -t /
// tar-based policy rollout would.
func backdate(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

// The old newest-mtime check could not see deletions or backdated edits:
// both leave the maximum mtime unchanged or lower. The fingerprint must
// change for each, and stay put when nothing changed.
func TestEngine_FingerprintSeesDeletionAndBackdatedEdit(t *testing.T) {
	dir := copyPolicyDir(t)
	eng := &Engine{policyDir: dir}

	before, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	again, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if again != before {
		t.Fatal("fingerprint changed with no file changes")
	}

	// Backdated content edit.
	rewritePolicyConfig(t, dir, "memory_poisoning: 0.85", "memory_poisoning: 0.6")
	backdate(t, filepath.Join(dir, "data", "policy_config.yaml"))
	edited, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if edited == before {
		t.Error("fingerprint did not change after a backdated edit")
	}

	// Deletion.
	if err := os.Remove(filepath.Join(dir, "tool.rego")); err != nil {
		t.Fatal(err)
	}
	deleted, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if deleted == edited {
		t.Error("fingerprint did not change after deleting tool.rego")
	}
}

// A backdated policy_config.yaml edit must be picked up by the poll, not
// just change the fingerprint.
func TestEngine_PollOncePicksUpBackdatedEdit(t *testing.T) {
	dir := copyPolicyDir(t)
	eng, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(eng.Stop)
	loaded, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}

	rewritePolicyConfig(t, dir, "memory_poisoning: 0.85", "memory_poisoning: 0.6")
	backdate(t, filepath.Join(dir, "data", "policy_config.yaml"))

	next := eng.pollOnce(loaded)
	if next == loaded {
		t.Fatal("pollOnce did not record the backdated edit as loaded")
	}
	if got := eng.SignalWeights()["memory_poisoning"]; got != 0.6 {
		t.Errorf("memory_poisoning weight after poll = %v, want 0.6", got)
	}
}

// A failed reload must not be recorded as seen: the next poll retries, so
// fixing the file is picked up even with a backdated mtime.
func TestEngine_PollOnceRetriesAfterFailedReload(t *testing.T) {
	dir := copyPolicyDir(t)
	eng, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(eng.Stop)
	loaded, err := eng.fingerprint()
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}

	// Break the config (no signal weights fails the load), backdated.
	writePolicyConfig(t, dir, "signal_weights: {}\n")
	backdate(t, filepath.Join(dir, "data", "policy_config.yaml"))
	if next := eng.pollOnce(loaded); next != loaded {
		t.Fatal("pollOnce recorded a failed reload as loaded")
	}
	if got := eng.SignalWeights()["memory_poisoning"]; got != 0.85 {
		t.Fatalf("weights changed after failed reload: memory_poisoning = %v, want 0.85", got)
	}

	// Fix it with a different weight, still backdated: the retry applies it.
	src, err := os.ReadFile(filepath.Join(policyDir(t), "data", "policy_config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writePolicyConfig(t, dir, string(src))
	rewritePolicyConfig(t, dir, "memory_poisoning: 0.85", "memory_poisoning: 0.6")
	backdate(t, filepath.Join(dir, "data", "policy_config.yaml"))
	if next := eng.pollOnce(loaded); next == loaded {
		t.Fatal("pollOnce did not apply the fix after a failed reload")
	}
	if got := eng.SignalWeights()["memory_poisoning"]; got != 0.6 {
		t.Errorf("memory_poisoning weight after retry = %v, want 0.6", got)
	}
}
