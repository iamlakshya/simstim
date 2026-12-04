package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestPolicyPendingAndLockdownStateFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)

	// policy.lock acquires and releases cleanly.
	unlock, err := LockPolicy(context.Background())
	if err != nil {
		t.Fatalf("LockPolicy: %v", err)
	}
	unlock()

	// policy-pending.json marks and clears layers and lockdown independently.
	en := true
	if err := MarkPolicyPending([]string{"box-a", "box-b"}, true, &en); err != nil {
		t.Fatalf("MarkPolicyPending: %v", err)
	}
	pf, err := LoadPolicyPending()
	if err != nil || len(pf.Hosts) != 2 || !pf.Hosts["box-a"].Layers || pf.Hosts["box-a"].Lockdown == nil || !*pf.Hosts["box-a"].Lockdown {
		t.Fatalf("LoadPolicyPending = %+v err=%v, want both hosts with layers+lockdown", pf, err)
	}
	if err := ClearPolicyPending("box-a", true, false); err != nil {
		t.Fatalf("ClearPolicyPending layers: %v", err)
	}
	pf, err = LoadPolicyPending()
	if err != nil || pf.Hosts["box-a"].Layers || pf.Hosts["box-a"].Lockdown == nil {
		t.Fatalf("after clearing layers only, box-a = %+v err=%v", pf.Hosts["box-a"], err)
	}
	if err := ClearPolicyPending("box-a", false, true); err != nil {
		t.Fatalf("ClearPolicyPending lockdown: %v", err)
	}
	pf, err = LoadPolicyPending()
	if err != nil {
		t.Fatalf("LoadPolicyPending: %v", err)
	}
	if _, exists := pf.Hosts["box-a"]; exists {
		t.Fatalf("box-a should be removed once both flags clear: %+v", pf)
	}

	// Laptop lockdown.json supports multiple scoped hosts and single-host lift without clobbering others.
	if LaptopLockdownEnabled("box-a") {
		t.Fatal("LaptopLockdownEnabled true before setting")
	}
	if err := SetLaptopLockdown(true, "box-a"); err != nil {
		t.Fatalf("SetLaptopLockdown(true, box-a): %v", err)
	}
	if err := SetLaptopLockdown(true, "box-b"); err != nil {
		t.Fatalf("SetLaptopLockdown(true, box-b): %v", err)
	}
	if !LaptopLockdownEnabled("box-a") || !LaptopLockdownEnabled("box-b") || LaptopLockdownEnabled("box-c") {
		t.Fatal("multi-host scoped laptop lockdown clobbered an earlier host")
	}
	if err := SetLaptopLockdown(false, "box-a"); err != nil {
		t.Fatalf("SetLaptopLockdown(false, box-a): %v", err)
	}
	if LaptopLockdownEnabled("box-a") || !LaptopLockdownEnabled("box-b") {
		t.Fatal("single-host lift should keep box-b locked down")
	}
	if err := SetLaptopLockdown(false, "box-b"); err != nil {
		t.Fatalf("SetLaptopLockdown(false, box-b): %v", err)
	}
	if LaptopLockdownEnabled("box-b") || LaptopLockdownEnabled("") {
		t.Fatal("lifting last scoped host should clear laptop lockdown")
	}
	// Global lockdown + single-host lift keeps all other hosts locked down.
	if err := SetLaptopLockdown(true, ""); err != nil {
		t.Fatalf("SetLaptopLockdown(true, all): %v", err)
	}
	if !LaptopLockdownEnabled("box-a") || !LaptopLockdownEnabled("box-b") || !LaptopLockdownEnabled("box-c") {
		t.Fatal("global laptop lockdown should match all hosts")
	}
	if err := SetLaptopLockdown(false, "box-a"); err != nil {
		t.Fatalf("SetLaptopLockdown(false, box-a from global): %v", err)
	}
	if LaptopLockdownEnabled("box-a") || !LaptopLockdownEnabled("box-b") || !LaptopLockdownEnabled("box-c") {
		t.Fatal("single-host lift from global lockdown should keep other hosts locked down")
	}
	if err := SetLaptopLockdown(true, "box-a"); err != nil {
		t.Fatalf("SetLaptopLockdown(true, box-a re-lock): %v", err)
	}
	if !LaptopLockdownEnabled("box-a") {
		t.Fatal("re-locking excluded host under global lockdown failed")
	}
	if err := SetLaptopLockdown(false, ""); err != nil {
		t.Fatalf("SetLaptopLockdown(false, all): %v", err)
	}
	if LaptopLockdownEnabled("box-a") || LaptopLockdownEnabled("box-b") {
		t.Fatal("LaptopLockdownEnabled true after global lift")
	}
}

func TestSessionPolicyDriftedAndHashStability(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	cfgDir := ConfigDir()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgText := "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"b.example.com\", \"a.example.com\"]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	s1, err := LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict 1: %v", err)
	}
	s2, err := LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict 2: %v", err)
	}
	h := &Host{Name: "box"}
	sess := Session{
		ID:    "s1",
		Name:  "work",
		Alive: true,
		State: api.StateWorking,
		Wall:  &api.WallInfo{Level: "process", Driver: "bwrap"},
	}
	layers1, _, hash1, err := SessionConfigLayers(s1, h, sess)
	if err != nil {
		t.Fatalf("SessionConfigLayers 1: %v", err)
	}
	_, _, hash2, err := SessionConfigLayers(s2, h, sess)
	if err != nil {
		t.Fatalf("SessionConfigLayers 2: %v", err)
	}
	if hash1 != hash2 {
		t.Fatalf("two reads of unchanged files produced different hashes: %s != %s", hash1, hash2)
	}

	// Adding a session-only (--in) rule leaves LayersHash identical -> no drift!
	withSessRule := append(append([]api.Layer(nil), layers1...), api.Layer{
		Kind:    api.LayerSession,
		Network: &api.LayerNetwork{Allow: []string{"temp.example.com"}},
	})
	sess.LayersHash = grant.LayersHash(withSessRule)
	if drifted, err := SessionPolicyDrifted(s1, h, sess); err != nil || drifted {
		t.Fatalf("session-only --in rule should not trigger policy drift: drifted=%v err=%v", drifted, err)
	}

	// Hand edit to config.toml changes LayersHash -> triggers drift and names layer "all".
	edited := "[sandbox]\npreset = \"locked\"\nwall = \"microvm\"\n[network]\nallow = [\"a.example.com\"]\ndeny = [\"evil.example.com\"]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict 3: %v", err)
	}
	if drifted, err := SessionPolicyDrifted(s3, h, sess); err != nil || !drifted {
		t.Fatalf("hand edit to config.toml did not trigger SessionPolicyDrifted: drifted=%v err=%v", drifted, err)
	}
	layers3, _, _, err := SessionConfigLayers(s3, h, sess)
	if err != nil {
		t.Fatalf("SessionConfigLayers 3: %v", err)
	}
	diff := DiffSessionLayers("box", sess, layers3, layers1)
	if len(diff.ChangedLayers) != 1 || diff.ChangedLayers[0] != "all" {
		t.Errorf("ChangedLayers = %v, want [all]", diff.ChangedLayers)
	}
	if len(diff.LiveChanges) == 0 || len(diff.NextStart) == 0 {
		t.Errorf("expected both live and next-start diff lines, got live=%v next=%v", diff.LiveChanges, diff.NextStart)
	}
}
