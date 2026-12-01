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
		got := SavedCopyIn("box", fmt.Sprintf("sess%04d", i))
		if len(got) != 1 || got[0] != fmt.Sprintf("/tmp/f-%d", i) {
			t.Fatalf("lost concurrent copy-in record %d: %v", i, got)
		}
	}

	// Refuses to commit an update that would push copy-in.json past copyInStoreMaxBytes,
	// preserving all existing records.
	huge := strings.Repeat("a", copyInStoreMaxBytes)
	if err := RememberCopyIn("box", "oversize", []string{huge}); err == nil {
		t.Fatal("RememberCopyIn exceeding copyInStoreMaxBytes succeeded, want error")
	}
	if got := SavedCopyIn("box", "sess0000"); len(got) != 1 {
		t.Fatalf("existing copy-in record lost after oversized write rejection: %v", got)
	}

	// Corrupt JSON must error and remain untouched rather than being wiped as empty.
	p := copyInStorePath()
	corrupt := []byte("{corrupt")
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RememberCopyIn("box", "after-corrupt", []string{"/tmp/x"}); err == nil {
		t.Fatal("RememberCopyIn succeeded on corrupt store, want error")
	}
	raw, err := os.ReadFile(p)
	if err != nil || string(raw) != string(corrupt) {
		t.Fatalf("corrupt copy-in.json was overwritten: %q, %v", raw, err)
	}

	// Oversized existing file on disk must error rather than being treated as empty.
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
	st, err := os.Stat(p)
	if err != nil || st.Size() != int64(len(oversized)) {
		t.Fatalf("oversized copy-in.json was modified: st=%v err=%v", st, err)
	}
}
