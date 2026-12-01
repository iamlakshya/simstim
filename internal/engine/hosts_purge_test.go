package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
)

type stubPurgeTransport struct {
	runFn func(ctx context.Context, remote string, stdin io.Reader) ([]byte, error)
}

func (s stubPurgeTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	return s.runFn(ctx, remote, stdin)
}

func (s stubPurgeTransport) Start(context.Context, string) (client.Proc, error) {
	return nil, errors.New("not implemented")
}

func (s stubPurgeTransport) ReachHint() string { return "stub" }

func TestRemoveHostPurgeAndDestroyHandleCorruptAndUnwritableRemovalRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tr := &clienttest.Transport{
		Features: []string{api.FeaturePurge},
		Answers: map[string]any{
			api.OpHostPurge: api.PurgeResult{
				RemovedSessions: []string{"s1"},
				Removed:         []string{"~/.local/share/" + brand.Name},
			},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	h := client.Host{
		Name:    "box",
		Trusted: true,
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	if err := st.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// Corrupt removal.json fails fast on both --purge and --destroy.
	recPath := st.RemovalRecordPath("box")
	if err := os.MkdirAll(filepath.Dir(recPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Purge: true, Confirm: "box"}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "removal_record_unreadable" {
		t.Fatalf("corrupt removal record --purge err = %v, want removal_record_unreadable", err)
	}
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Destroy: true, Confirm: "box"}, nil)
	if !errors.As(err, &ee) || ee.Code != "removal_record_unreadable" {
		t.Fatalf("corrupt removal record --destroy err = %v, want removal_record_unreadable", err)
	}
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}

	// Unwritable checkpoint path during --purge returns removal_checkpoint_failed AND preserves partial result.
	tr2 := &clienttest.Transport{
		Features: []string{api.FeaturePurge},
		Answers: map[string]any{
			api.OpHostPurge: api.PurgeResult{
				RemovedSessions: []string{"s1"},
				Removed:         []string{"~/.local/share/" + brand.Name},
			},
		},
	}
	m2 := clienttest.NewMachine(client.MachineRunning, tr2)
	eng2, st2 := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m2})
	if err := st2.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	// Replace removal.json with a non-empty directory after LoadRemovalRecord? No: LoadRemovalRecord
	// reads recPath, which fails on a directory. Instead block writing inside a helper test via
	// runHostPurgeStep after pre-creating a blocker directory at RemovalRecordPath.
	recPath2 := st2.RemovalRecordPath("box")
	if err := os.MkdirAll(filepath.Join(recPath2, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	var rec client.RemovalRecord
	rec.Host = "box"
	partial := RemoveHostResult{Host: "box", HostEntry: h, Purged: true}
	_, err = eng2.runHostPurgeStep(eng2.clientCtx(ctx), h, RemoveHostRequest{Host: "box", Purge: true, Confirm: "box"}, &rec, &partial, false, false, NopObserver{})
	if !errors.As(err, &ee) || ee.Code != "removal_checkpoint_failed" {
		t.Fatalf("checkpoint write err = %v, want removal_checkpoint_failed", err)
	}
	if !slices.Equal(partial.RemovedSessions, []string{"s1"}) || len(partial.Removed) != 1 {
		t.Fatalf("partial result lost after checkpoint failure: %+v", partial)
	}
}

func TestRunPurgeLoginsStepProbeFailuresAndKeptThenDeleteRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)
	h := client.Host{Name: "lab", Trusted: true}

	// 1. Helper gone + transport failure with DeleteLogins=true returns error.
	failTransport := func() (client.Transport, error) {
		return nil, errors.New("ssh unreachable")
	}
	rec := client.RemovalRecord{Host: "lab"}
	res := RemoveHostResult{Host: "lab"}
	err := eng.runPurgeLoginsStep(ctx, h, RemoveHostRequest{Host: "lab", Purge: true, DeleteLogins: true}, &rec, true, failTransport, &res, NopObserver{})
	if err == nil {
		t.Fatal("expected error when helperGone + transport fails + DeleteLogins=true")
	}

	// 2. Helper gone + probe error with DeleteLogins=false warns, does not set PurgeLoginsDone.
	probeFailTr := stubPurgeTransport{runFn: func(context.Context, string, io.Reader) ([]byte, error) {
		return nil, errors.New("probe command failed")
	}}
	var warns []string
	obs := FuncObserver{OnStep: func(s Step) {
		if s.State == StepWarn {
			warns = append(warns, s.ID)
		}
	}}
	rec = client.RemovalRecord{Host: "lab"}
	res = RemoveHostResult{Host: "lab"}
	err = eng.runPurgeLoginsStep(ctx, h, RemoveHostRequest{Host: "lab", Purge: true, DeleteLogins: false}, &rec, true, func() (client.Transport, error) { return probeFailTr, nil }, &res, obs)
	if err != nil {
		t.Fatalf("probe error without DeleteLogins returned err = %v, want nil with warning", err)
	}
	if rec.PurgeLoginsDone || !slices.Contains(warns, "host.rm.purge.logins.probe_failed") || len(res.Warnings) == 0 {
		t.Fatalf("probe warn state = (done=%v, warns=%v, res.Warnings=%v)", rec.PurgeLoginsDone, warns, res.Warnings)
	}

	// 3. Keeping logins records PurgeLoginsKept (not PurgeLoginsDone); retry with --delete-logins deletes them.
	var deleted bool
	delTr := stubPurgeTransport{runFn: func(_ context.Context, remote string, _ io.Reader) ([]byte, error) {
		if strings.Contains(remote, "rm -f") {
			deleted = true
		}
		return nil, nil
	}}
	rec = client.RemovalRecord{Host: "lab", PurgeLoginFiles: []string{"~/.claude/.credentials.json"}}
	res = RemoveHostResult{Host: "lab"}
	err = eng.runPurgeLoginsStep(ctx, h, RemoveHostRequest{Host: "lab", Purge: true, DeleteLogins: false, Interactive: false}, &rec, false, func() (client.Transport, error) { return delTr, nil }, &res, NopObserver{})
	if err != nil {
		t.Fatalf("keep logins: %v", err)
	}
	if rec.PurgeLoginsDone || !rec.PurgeLoginsKept || res.DeletedLogins || deleted {
		t.Fatalf("after keep: rec=%+v res=%+v deleted=%v", rec, res, deleted)
	}
	// Reload saved removal record and retry WITH DeleteLogins=true.
	savedRec, ok, lerr := st.LoadRemovalRecord("lab")
	if lerr != nil || !ok || savedRec.PurgeLoginsDone || !savedRec.PurgeLoginsKept {
		t.Fatalf("loaded removal record = (%+v, ok=%v, err=%v)", savedRec, ok, lerr)
	}
	resRetry := RemoveHostResult{Host: "lab"}
	err = eng.runPurgeLoginsStep(ctx, h, RemoveHostRequest{Host: "lab", Purge: true, DeleteLogins: true}, &savedRec, false, func() (client.Transport, error) { return delTr, nil }, &resRetry, NopObserver{})
	if err != nil {
		t.Fatalf("retry --delete-logins: %v", err)
	}
	if !savedRec.PurgeLoginsDone || savedRec.PurgeLoginsKept || !resRetry.DeletedLogins || !deleted {
		t.Fatalf("after delete retry: rec=%+v res=%+v deleted=%v", savedRec, resRetry, deleted)
	}
}

func TestPurgeBaselineCheckReportsCorruptBaselineFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)
	h := client.Host{Name: "basebox"}

	bp := st.BaselinePath("basebox")
	if err := os.MkdirAll(filepath.Dir(bp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp, []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warnStep Step
	obs := FuncObserver{OnStep: func(s Step) {
		if s.State == StepWarn {
			warnStep = s
		}
	}}
	res := RemoveHostResult{Host: "basebox"}
	eng.purgeBaselineCheck(ctx, h, nil, &res, obs)
	if res.BaselineError == "" || warnStep.ID != "host.rm.purge.baseline" {
		t.Fatalf("corrupt baseline check = (BaselineError=%q, warnStep=%+v)", res.BaselineError, warnStep)
	}
}
