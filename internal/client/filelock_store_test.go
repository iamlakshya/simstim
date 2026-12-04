package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLockFileStorePathEnforcesSharedDeadlineAndStoreIndependence(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	pathA := filepath.Join(dirA, "copy-in.json")
	pathB := filepath.Join(dirB, "copy-in.json")

	unlockA, err := lockFileStorePath(context.Background(), pathA, time.Second)
	if err != nil {
		t.Fatalf("lockFileStorePath(A): %v", err)
	}
	defer unlockA()

	// Unrelated store B must acquire immediately while store A is held.
	startB := time.Now()
	unlockB, err := lockFileStorePath(context.Background(), pathB, time.Second)
	if err != nil {
		t.Fatalf("lockFileStorePath(B) while A held: %v", err)
	}
	unlockB()
	if elapsed := time.Since(startB); elapsed > 200*time.Millisecond {
		t.Fatalf("unrelated store B waited %s behind store A", elapsed)
	}

	// Second caller on store A must time out promptly within one wait window.
	startA2 := time.Now()
	_, err = lockFileStorePath(context.Background(), pathA, 80*time.Millisecond)
	if !errors.Is(err, errLockBusy) {
		t.Fatalf("second lockFileStorePath(A) err = %v, want errLockBusy", err)
	}
	if elapsed := time.Since(startA2); elapsed > 500*time.Millisecond {
		t.Fatalf("contended store A waited %s, want ~80ms", elapsed)
	}
}

func TestRememberGrantsRefusesOversizedWriteAndPreservesExistingFile(t *testing.T) {
	origMax := maxTrustFileBytes
	maxTrustFileBytes = 512
	t.Cleanup(func() { maxTrustFileBytes = origMax })

	st := NewStore(Roots{StateDir: t.TempDir()})
	if _, err := st.RememberGrants("box", "/repo/small", "h1", map[string]bool{"example.com": true}); err != nil {
		t.Fatalf("initial RememberGrants: %v", err)
	}

	// An oversized grant payload must fail with grant_trust_file and keep the valid file intact.
	bigAnswers := map[string]bool{}
	for i := range 40 {
		bigAnswers[strings.Repeat("a", 20)+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+".example.com"] = true
	}
	_, err := st.RememberGrants("box", "/repo/huge", "h2", bigAnswers)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_trust_file" {
		t.Fatalf("oversized RememberGrants err = %v, want grant_trust_file", err)
	}

	// Previous valid record must still load cleanly with no warning.
	got := st.LoadGrantAnswers("box")
	if got.Warning != nil {
		t.Fatalf("LoadGrantAnswers warning after refused oversized write: %v", got.Warning)
	}
	if rec, ok := got.Records["/repo/small"]; !ok || rec.Hash != "h1" {
		t.Fatalf("existing record lost after refused oversized write: %+v", got.Records)
	}
}

func TestReadLiveForwardMarkerRejectsOversizedJSON(t *testing.T) {
	st := NewStore(Roots{StateDir: t.TempDir()})
	t.Setenv("XDG_STATE_HOME", st.StateDir())
	release := RegisterActiveForward("box", "s1", 3000, 41234)
	defer release()

	// Overwrite the active marker with >4096 bytes while keeping its lock held.
	dir := activeForwardsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			p := filepath.Join(dir, e.Name())
			if err := os.WriteFile(p, make([]byte, 8192), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, ok := LookupActiveForward("box", "s1", 3000); ok {
		t.Fatal("LookupActiveForward accepted oversized marker")
	}
}
