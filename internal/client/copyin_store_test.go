package client

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestCopyInStoreConcurrentCapAndCorruptPreservation(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- RememberCopyIn("box", fmt.Sprintf("sess%04d", i), []string{fmt.Sprintf("/tmp/f-%d", i)})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RememberCopyIn: %v", err)
		}
	}
	for i := range n {
		got, err := SavedCopyIn("box", fmt.Sprintf("sess%04d", i))
		if err != nil || len(got) != 1 || got[0] != fmt.Sprintf("/tmp/f-%d", i) {
			t.Fatalf("lost concurrent copy-in record %d: (%v, %v)", i, got, err)
		}
	}

	// Structured CopyInRecord round-trips alongside legacy []string entries and forgets cleanly.
	wantRec := CopyInRecord{
		Specs:   []string{"/tmp/cli.txt:/home/agent/cli.txt"},
		Repo:    "github.com/acme/api",
		Profile: "dev",
	}
	if err := RememberCopyInRecord("box", "layered1", wantRec); err != nil {
		t.Fatalf("RememberCopyInRecord: %v", err)
	}
	gotRec, ok, err := SavedCopyInRecord("box", "layered1")
	if err != nil || !ok || gotRec.Repo != wantRec.Repo || gotRec.Profile != wantRec.Profile || len(gotRec.Specs) != 1 || gotRec.Specs[0] != wantRec.Specs[0] {
		t.Fatalf("SavedCopyInRecord(layered1) = (%+v, %v, %v), want %+v", gotRec, ok, err, wantRec)
	}
	gotLegacy, ok, err := SavedCopyInRecord("box", "sess0000")
	if err != nil || !ok || gotLegacy.Repo != "" || gotLegacy.Profile != "" || len(gotLegacy.Specs) != 1 {
		t.Fatalf("SavedCopyInRecord(legacy) = (%+v, %v, %v)", gotLegacy, ok, err)
	}
	ForgetCopyIn("box", "layered1")
	if _, ok, err := SavedCopyInRecord("box", "layered1"); err != nil || ok {
		t.Fatalf("SavedCopyInRecord after ForgetCopyIn = (ok=%v, err=%v), want false, nil", ok, err)
	}

	// Refuses to commit an update that would push copy-in.json past copyInStoreMaxBytes,
	// preserving all existing records.
	huge := strings.Repeat("a", copyInStoreMaxBytes)
	if err := RememberCopyIn("box", "oversize", []string{huge}); err == nil {
		t.Fatal("RememberCopyIn exceeding copyInStoreMaxBytes succeeded, want error")
	}
	if got, err := SavedCopyIn("box", "sess0000"); err != nil || len(got) != 1 {
		t.Fatalf("existing copy-in record lost after oversized write rejection: (%v, %v)", got, err)
	}

	// Corrupt JSON must error on both RememberCopyIn and SavedCopyIn and remain untouched.
	p := copyInStorePath()
	corrupt := []byte("{corrupt")
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RememberCopyIn("box", "after-corrupt", []string{"/tmp/x"}); err == nil {
		t.Fatal("RememberCopyIn succeeded on corrupt store, want error")
	}
	if _, err := SavedCopyIn("box", "sess0000"); err == nil {
		t.Fatal("SavedCopyIn succeeded on corrupt store, want error")
	}
	raw, err := os.ReadFile(p)
	if err != nil || string(raw) != string(corrupt) {
		t.Fatalf("corrupt copy-in.json was overwritten: %q, %v", raw, err)
	}

	// Oversized existing file on disk must error on both RememberCopyIn and SavedCopyIn.
	oversized := make([]byte, copyInStoreMaxBytes+64)
	for i := range oversized {
		oversized[i] = ' '
	}
	if err := os.WriteFile(p, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RememberCopyIn("box", "after-oversized", []string{"/tmp/y"}); err == nil {
		t.Fatal("RememberCopyIn succeeded on oversized store, want error")
	}
	if _, err := SavedCopyIn("box", "sess0000"); err == nil {
		t.Fatal("SavedCopyIn succeeded on oversized store, want error")
	}
	st, err := os.Stat(p)
	if err != nil || st.Size() != int64(len(oversized)) {
		t.Fatalf("oversized copy-in.json was modified: st=%v err=%v", st, err)
	}

	// Symlink at copy-in.json must be refused rather than followed.
	target := p + ".target"
	if err := os.WriteFile(target, []byte(`{"box/sess0000":["/tmp/x"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := SavedCopyIn("box", "sess0000"); err == nil {
		t.Fatal("SavedCopyIn followed symlink at copy-in.json, want error")
	}
}
