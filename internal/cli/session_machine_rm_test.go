package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestNewMachineRMAlreadyGone(t *testing.T) {
	var created *fakeE2BMachine
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 90, Arch: "amd64"}
		return nil
	})
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
		t.Fatalf("new --machine e2b: %v", err)
	}
	// Provider removes the sandbox externally.
	created.setState(client.MachineMissing)

	// Wrong session name on the gone machine must NOT forget it.
	if _, _, err := runRootCLI(t, "rm", "-y", "m-work/other"); err == nil {
		t.Fatal("rm with wrong session name succeeded on gone machine")
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatal("host m-work forgotten on wrong session name")
	}

	// rm --json without -y must fail with needs_answer and keep the host.
	_, _, err := runRootCLI(t, "rm", "--json", "m-work/work")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindNeedsAnswer {
		t.Fatalf("rm --json without -y err = %#v, want KindNeedsAnswer", err)
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatal("host m-work forgotten by rm --json without -y")
	}

	// Matching session name with -y --json forgets the host without error and emits valid schema JSON.
	rmOut, stderr, err := runRootCLI(t, "rm", "-y", "--json", "m-work/work")
	if err != nil {
		t.Fatalf("rm gone session machine failed: %v\n%s", err, stderr)
	}
	if err := schema.ValidateCLIOutput("rm", []byte(rmOut)); err != nil {
		t.Fatalf("rm gone --json schema: %v\n%s", err, rmOut)
	}
	var rmJSON schema.RemoveResult
	if err := json.Unmarshal([]byte(rmOut), &rmJSON); err != nil || rmJSON.Host != "m-work" || !rmJSON.Deleted || rmJSON.ID != "abcd2342" || rmJSON.Address != "m-work/abcd2342" {
		t.Fatalf("rm gone --json = %q, decoded = %+v, err = %v", rmOut, rmJSON, err)
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work still present after rm on gone machine")
	}
}

func TestNewMachineRollbackAndCountPartialFailure(t *testing.T) {
	t.Run("destroy failure leaves host marked machine in hosts.toml", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
			m.destroyErr = errors.New("api unreachable")
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 70, Arch: "amd64"}
			m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "boom"})
			return nil
		})
		_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
		if err == nil {
			t.Fatal("expected start failure")
		}
		if !strings.Contains(stderr, "host rm m-work --destroy") {
			t.Errorf("stderr lacked host rm --destroy hint:\n%s", stderr)
		}
		h, ferr := client.FindHost("m-work")
		if ferr != nil || !h.IsSessionMachine() {
			t.Fatalf("expected leftover session machine host in hosts.toml, got %+v, %v", h, ferr)
		}
	})

	t.Run("count creates independent machines and rolls back only failed one", func(t *testing.T) {
		var machines []*fakeE2BMachine
		newFakeE2BProvider(t, func(idx int, _ provider.Request, m *fakeE2BMachine) error {
			machines = append(machines, m)
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 60, Arch: "amd64"}
			if idx == 2 {
				m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "second failed"})
			}
			return nil
		})
		stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "job", "--count", "2", "--detach", "--json")
		if err == nil {
			t.Fatal("expected partial failure exit error")
		}
		if len(machines) != 2 {
			t.Fatalf("created %d machines, want 2", len(machines))
		}
		if machines[0].stateNow() != client.MachineRunning {
			t.Fatalf("machine 1 state = %q, want running\nstderr:\n%s", machines[0].stateNow(), stderr)
		}
		if machines[1].stateNow() != client.MachineMissing {
			t.Fatalf("machine 2 state = %q, want missing after rollback", machines[1].stateNow())
		}
		if _, err := client.FindHost("m-job-1"); err != nil {
			t.Fatalf("m-job-1 missing: %v", err)
		}
		if _, err := client.FindHost("m-job-2"); err == nil {
			t.Fatal("m-job-2 should have been forgotten after rollback")
		}
		var arr []map[string]any
		if err := json.Unmarshal([]byte(stdout), &arr); err != nil || len(arr) != 2 {
			t.Fatalf("count JSON = %q, err = %v", stdout, err)
		}
		if arr[0]["host"] != "m-job-1" || arr[1]["name"] != "job-2" {
			t.Fatalf("count JSON items = %+v", arr)
		}
		assertJSONOnlyStderr(t, stderr)
	})
}

func TestNewMachineBootFailedRollbackAndDowngradeNone(t *testing.T) {
	var machines []*fakeE2BMachine
	var captured api.NewArgs
	prepareCalled := 0
	newFakeE2BProvider(t, func(idx int, _ provider.Request, m *fakeE2BMachine) error {
		machines = append(machines, m)
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		if idx == 1 {
			m.tr.Fail("sandbox.prepare", &proto.Error{Code: "prepare_failed", Message: "runsc boot failed"})
		} else {
			m.tr.Fail("sandbox.prepare", &proto.Error{Code: "unexpected_prepare", Message: "sandbox.prepare must not run on --wall none --downgrade"})
		}
		m.tr.OnNew = func(a api.NewArgs) {
			captured = a
		}
		return nil
	})

	// First run: test boot fails -> prepare_failed with --wall none --downgrade hint, machine destroyed and forgotten.
	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "prepare_failed" {
		t.Fatalf("bootFailed err = %#v, want prepare_failed", err)
	}
	if !strings.Contains(ue.Hint, "--machine e2b --wall none --downgrade") {
		t.Errorf("bootFailed hint = %q, want --machine e2b --wall none --downgrade", ue.Hint)
	}
	if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
		t.Fatalf("machine not rolled back after bootFailed: %+v", machines)
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("m-work left in hosts.toml after bootFailed rollback")
	}

	// Second run: following the hint (--wall none --downgrade) skips sandbox.prepare and starts with DowngradedFrom=gvisor.
	stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--wall", "none", "--downgrade", "--detach", "--json")
	if err != nil {
		t.Fatalf("--wall none --downgrade failed: %v\nstderr:\n%s", err, stderr)
	}
	if err := schema.ValidateCLIOutput("session", []byte(stdout)); err != nil {
		t.Fatalf("new --json schema: %v\n%s", err, stdout)
	}
	assertJSONOnlyStderr(t, stderr)
	if len(machines) != 2 || machines[1].stateNow() != client.MachineRunning {
		t.Fatalf("recovery machine state = %+v, want running", machines)
	}
	for _, op := range machines[1].tr.Requests() {
		if op == "sandbox.prepare" {
			prepareCalled++
		}
	}
	if prepareCalled != 0 {
		t.Fatalf("sandbox.prepare ran %d times on --wall none --downgrade, want 0", prepareCalled)
	}
	if captured.Wall != api.LevelNone || !captured.Downgrade || captured.DowngradedFrom != api.LevelGVisor {
		t.Fatalf("captured new args = wall:%q downgrade:%v from:%q, want none/true/gvisor",
			captured.Wall, captured.Downgrade, captured.DowngradedFrom)
	}
}

func TestNewMachineSaveHostFailureRetainsOwnerRecord(t *testing.T) {
	var created *fakeE2BMachine
	var savedHostsBeforeStart []byte
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
		m.tr.OnNew = func(api.NewArgs) {
			// Snapshot hosts.toml (which lacks session_id), then corrupt it so the
			// post-start SaveHost fails deterministically on every platform.
			savedHostsBeforeStart, _ = os.ReadFile(client.HostsPath())
			_ = os.WriteFile(client.HostsPath(), []byte("[[hosts]\nbroken = [[\n"), 0o600)
		}
		return nil
	})

	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_save_failed" {
		t.Fatalf("err = %#v, want machine_save_failed", err)
	}
	if !strings.Contains(ue.Msg, "m-work/abcd2342") {
		t.Fatalf("error message = %q, want started host/session ID m-work/abcd2342", ue.Msg)
	}
	if created == nil || created.stateNow() != client.MachineRunning {
		t.Fatalf("already-started machine must not be rolled back on SaveHost failure")
	}

	// Restore pre-start hosts.toml (without session_id) and rename the session:
	// the fallback owner record under HostStateDir must still identify ownership
	// so `rm` destroys the provider machine and cleans up the fallback record.
	if err := os.WriteFile(client.HostsPath(), savedHostsBeforeStart, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := client.FindHost("m-work")
	if err != nil || h.Machine.SessionID != "" {
		t.Fatalf("pre-rm host = %+v, err=%v, want empty SessionID", h, err)
	}
	if got := client.DefaultStore().LoadSessionMachineOwner("m-work"); got != "abcd2342" {
		t.Fatalf("LoadSessionMachineOwner(m-work) = %q, want abcd2342", got)
	}

	created.tr.SetSessions([]client.Session{{ID: "abcd2342", Name: "renamed-work", Agent: "shell", Alive: true}})
	created.tr.Answers["delete"] = api.DeleteResult{Deleted: true}
	if _, stderr, err := runRootCLI(t, "rm", "-y", "m-work/renamed-work"); err != nil {
		t.Fatalf("rm renamed session failed: %v\n%s", err, stderr)
	}
	if created.stateNow() != client.MachineMissing {
		t.Fatalf("machine state after rm of renamed session = %q, want missing", created.stateNow())
	}
	if got := client.DefaultStore().LoadSessionMachineOwner("m-work"); got != "" {
		t.Fatalf("fallback owner record still present after forget: %q", got)
	}
}

func TestForgetGoneSessionMachineChecksCreatedAndSurfacesCleanupErrors(t *testing.T) {
	st := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
	})
	hOld := client.Host{
		Name: "m-work",
		Machine: &client.Machine{
			Provider:  "e2b",
			ID:        "sbx-1",
			Created:   "2026-12-01T00:00:00Z",
			Session:   "work",
			SessionID: "abcd2342",
		},
	}
	hRecreated := client.Host{
		Name: "m-work",
		Machine: &client.Machine{
			Provider:  "e2b",
			ID:        "sbx-1",
			Created:   "2026-12-02T00:00:00Z",
			Session:   "work",
			SessionID: "abcd2342",
		},
	}
	if err := st.SaveHost(context.Background(), hRecreated); err != nil {
		t.Fatalf("SaveHost: %v", err)
	}
	// Created timestamp mismatch must refuse with host_changed.
	err := forgetGoneSessionMachineLocked(context.Background(), st, hOld, "abcd2342")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_changed" {
		t.Fatalf("Created mismatch err = %v, want host_changed", err)
	}
	if _, ferr := st.FindHost("m-work"); ferr != nil {
		t.Fatalf("m-work forgotten despite Created mismatch: %v", ferr)
	}

	// Corrupt folder-sessions.json must surface cleanup_failed instead of nil.
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.StateDir(), "folder-sessions.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = forgetGoneSessionMachineLocked(context.Background(), st, hRecreated, "abcd2342")
	var ee *engine.Error
	if !errors.As(err, &ee) || ee.Code != "cleanup_failed" {
		t.Fatalf("corrupt folder-sessions err = %v, want cleanup_failed engine.Error", err)
	}
	if !strings.Contains(ee.Try.Text, st.AbbrevPath(st.StateDir())) {
		t.Fatalf("cleanup_failed Try = %q, want state dir path", ee.Try.Text)
	}
}

func TestNewRollbackCleanupErrorFormatsSingleSentenceAndCancelWording(t *testing.T) {
	cmd := newCmd()
	h := client.Host{
		Name:    "m-rbfloor",
		Machine: &client.Machine{Provider: "e2b", ID: "sbx-1"},
	}
	cleanErr := &engine.Error{
		Code:    "cleanup_failed",
		Kind:    client.KindFailed,
		Message: "destroyed m-rbfloor, but could not remove it from hosts.toml: permission denied",
	}

	cause := &client.UserError{
		Msg:  "e2b needs --downgrade",
		Hint: brand.Name + " new --machine e2b --wall none --downgrade (records a downgrade)",
		Code: "wall_floor",
		Kind: client.KindRefused,
	}
	rep := describe(newRollbackCleanupError(cmd, h, cause, cleanErr), cmd)
	if strings.Count(rep.msg, "destroyed m-rbfloor") != 1 {
		t.Fatalf("stuttered rollback message: %q", rep.msg)
	}
	if strings.Contains(rep.try, "). Run ") || !strings.HasSuffix(rep.try, ".") {
		t.Fatalf("rollback Try must be one imperative sentence, got %q", rep.try)
	}
	if !strings.Contains(rep.try, brand.Name+" host rm m-rbfloor") || !strings.Contains(rep.try, "--downgrade") {
		t.Fatalf("rollback Try missing commands: %q", rep.try)
	}

	cancelRep := describe(newRollbackCleanupError(cmd, h, cancelled(), cleanErr), cmd)
	if strings.Contains(cancelRep.msg, "Nothing changed") {
		t.Fatalf("cancel rollback message still claims Nothing changed: %q", cancelRep.msg)
	}
	if cancelRep.try != "Run "+brand.Name+" host rm m-rbfloor to remove the leftover entry." {
		t.Fatalf("cancel rollback Try = %q", cancelRep.try)
	}
}
