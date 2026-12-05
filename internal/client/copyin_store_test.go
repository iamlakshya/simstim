package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// copyInLockWaitContext counts ctx.Done() observations made while copyInPath
// holds an entry in pathLocks (i.e. inside ForgetCopyInBatch, after any
// preceding RPC has finished) and closes reached once the count reaches target.
type copyInLockWaitContext struct {
	context.Context
	copyInPath string
	target     int64
	calls      atomic.Int64
	reached    chan struct{}
	once       sync.Once
}

func (c *copyInLockWaitContext) Done() <-chan struct{} {
	pathLocksMu.Lock()
	inStore := pathLocks[c.copyInPath] != nil
	pathLocksMu.Unlock()
	if inStore {
		if n := c.calls.Add(1); c.target > 0 && n >= c.target {
			c.once.Do(func() { close(c.reached) })
		}
	}
	return c.Context.Done()
}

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

	// Batch forget removes multiple sessions in one transaction and honours ctx
	// cancellation on both the in-process path mutex and copy-in.json.lock.
	st2 := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})
	st2Path := filepath.Clean(st2.copyInStorePath())
	var batchIDs []string
	for i := range 10 {
		id := fmt.Sprintf("prn%05d", i)
		batchIDs = append(batchIDs, id)
		if err := st2.RememberCopyIn("box", id, []string{"/tmp/a"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st2.RememberCopyIn("box", "keep0001", []string{"/tmp/keep"}); err != nil {
		t.Fatal(err)
	}
	if err := st2.RememberCopyIn("other", batchIDs[0], []string{"/tmp/other"}); err != nil {
		t.Fatal(err)
	}

	// Pre-cancelled ctx aborts before acquiring any lock.
	preCancel, cancelPre := context.WithCancel(t.Context())
	cancelPre()
	preObs := &copyInLockWaitContext{Context: preCancel, copyInPath: st2Path}
	st2.ForgetCopyInBatch(preObs, "box", batchIDs)
	if got := preObs.calls.Load(); got != 0 {
		t.Fatalf("pre-cancelled ForgetCopyInBatch entered lock wait %d times, want 0", got)
	}

	// Contended in-process path mutex aborts promptly on ctx cancel.
	releaseMu, err := acquirePathMutex(st2Path, time.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("acquirePathMutex: %v", err)
	}
	muParent, cancelMu := context.WithCancel(t.Context())
	muObs := &copyInLockWaitContext{
		Context:    muParent,
		copyInPath: st2Path,
		target:     1,
		reached:    make(chan struct{}),
	}
	muDone := make(chan struct{})
	go func() {
		defer close(muDone)
		st2.ForgetCopyInBatch(muObs, "box", batchIDs)
	}()
	select {
	case <-muObs.reached:
	case <-time.After(copyInStoreLockWait):
		cancelMu()
		releaseMu()
		<-muDone
		t.Fatal("ForgetCopyInBatch never waited on contended path mutex")
	}
	cancelMu()
	select {
	case <-muDone:
	case <-time.After(copyInStoreLockWait):
		releaseMu()
		<-muDone
		t.Fatal("ForgetCopyInBatch did not abort on ctx cancel while path mutex was held")
	}
	releaseMu()

	// Conn.Prune with many removed sessions uses one ctx-bounded batch transaction
	// and aborts promptly on ctx cancel while copy-in.json.lock is held.
	pruneSessions := make([]api.PruneSession, len(batchIDs))
	for i, id := range batchIDs {
		pruneSessions[i] = api.PruneSession{ID: id, Action: "removed"}
	}
	conn := dialStubBridgeConn(t, "box", []string{api.FeatureEvents}, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpPrune {
			return api.PruneResult{Sessions: pruneSessions}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op"}
	})
	unlockLock, err := lockPathContext(t.Context(), st2Path+".lock", time.Second, true)
	if err != nil {
		t.Fatalf("lock copy-in.json.lock: %v", err)
	}
	pruneParent, cancelPrune := context.WithCancel(WithStore(t.Context(), st2))
	pruneObs := &copyInLockWaitContext{
		Context:    pruneParent,
		copyInPath: st2Path,
		target:     1, // lockPathContext on copy-in.json.lock (runs while pathLocks entry is held)
		reached:    make(chan struct{}),
	}
	pruneErrCh := make(chan error, 1)
	go func() {
		_, err := conn.Prune(pruneObs, api.PruneArgs{})
		pruneErrCh <- err
	}()
	select {
	case <-pruneObs.reached:
	case <-time.After(copyInStoreLockWait):
		cancelPrune()
		unlockLock()
		<-pruneErrCh
		t.Fatal("Conn.Prune never entered copy-in.json.lock wait")
	}
	cancelPrune()
	select {
	case err := <-pruneErrCh:
		if err != nil {
			unlockLock()
			t.Fatalf("Conn.Prune with contended lock and post-RPC cancel: %v", err)
		}
	case <-time.After(copyInStoreLockWait):
		unlockLock()
		<-pruneErrCh
		t.Fatal("Conn.Prune did not abort copy-in cleanup on ctx cancel")
	}
	if got := pruneObs.calls.Load(); got != 1 {
		unlockLock()
		t.Fatalf("Conn.Prune file-lock ctx observations = %d, want 1 (one batch)", got)
	}
	unlockLock()

	// Once lock is released, Conn.Prune forgets all removed sessions in one batch
	// while preserving kept sessions and other hosts.
	uncontendedObs := &copyInLockWaitContext{
		Context:    WithStore(t.Context(), st2),
		copyInPath: st2Path,
	}
	if _, err := conn.Prune(uncontendedObs, api.PruneArgs{}); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if got := uncontendedObs.calls.Load(); got != 1 {
		t.Fatalf("uncontended Conn.Prune file-lock ctx observations = %d, want 1 (one batch)", got)
	}
	for _, id := range batchIDs {
		if got, err := st2.SavedCopyIn("box", id); err != nil || len(got) != 0 {
			t.Fatalf("SavedCopyIn(box, %s) after batch Prune = (%v, %v), want empty", id, got, err)
		}
	}
	if got, err := st2.SavedCopyIn("box", "keep0001"); err != nil || len(got) != 1 {
		t.Fatalf("SavedCopyIn(box, keep0001) = (%v, %v), want preserved", got, err)
	}
	if got, err := st2.SavedCopyIn("other", batchIDs[0]); err != nil || len(got) != 1 {
		t.Fatalf("SavedCopyIn(other, %s) = (%v, %v), want preserved", batchIDs[0], got, err)
	}
}
