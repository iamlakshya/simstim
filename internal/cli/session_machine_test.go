package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestNewMachineProviderAndFlagErrors(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	_, _, err := runRootCLI(t, "new", "--machine", "lima", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_provider" || ue.Kind != client.KindUsage {
		t.Fatalf("lima err = %#v, want machine_provider usage error", err)
	}
	if ue.Msg != "lima cannot make a machine for each session. Only e2b can." {
		t.Errorf("msg = %q", ue.Msg)
	}
	if ue.Hint != brand.Name+" new --machine e2b" {
		t.Errorf("hint = %q", ue.Hint)
	}

	_, _, err = runRootCLI(t, "new", "--machine", "", "--detach")
	if !errors.As(err, &ue) || ue.Code != "machine_provider" || ue.Kind != client.KindUsage {
		t.Fatalf("empty --machine err = %#v, want machine_provider usage error", err)
	}
	if !strings.Contains(ue.Msg, "Only e2b") {
		t.Errorf("empty --machine msg = %q", ue.Msg)
	}

	for _, args := range [][]string{
		{"new", "my-vps", "--machine", "e2b", "--detach"},
		{"new", "--machine", "e2b", "--in", "other", "--detach"},
		{"new", "--machine", "e2b", "--dry-run"},
	} {
		_, _, err := runRootCLI(t, args...)
		if !errors.As(err, &ue) || ue.Code != "flags_conflict" {
			t.Fatalf("%v err = %#v, want flags_conflict", args, err)
		}
	}

	// Completion offers e2b for `new --machine`.
	out, _, err := runRootCLI(t, "__complete", "new", "--machine", "")
	if err != nil {
		t.Fatalf("__complete new --machine: %v", err)
	}
	if !strings.Contains(out, "e2b\t") {
		t.Fatalf("completion output = %q, want e2b", out)
	}
}

func TestNewMachineMissingTokenAndConfigCheck(t *testing.T) {
	fp := newFakeE2BProvider(t, func(_ int, req provider.Request, _ *fakeE2BMachine) error {
		if req.TokenCommand == "" {
			return &client.UserError{Msg: "no E2B API key", Code: "no_api_key"}
		}
		return nil
	})

	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_token" {
		t.Fatalf("missing token err = %#v, want machine_token", err)
	}
	if !strings.Contains(ue.Msg, "No API key for e2b") || !strings.Contains(ue.Hint, `[machines.e2b] token_command`) || !strings.HasSuffix(ue.Hint, ".") {
		t.Fatalf("err = %q / hint = %q", ue.Msg, ue.Hint)
	}

	// Valid [machines.e2b] passes config check and forwards template + token_command.
	writeTestSettings(t, "[machines.e2b]\ntoken_command = \"echo key\"\ntemplate = \"custom-tpl\"\n")
	chkOut, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 {
		t.Fatalf("config check failed (%d):\n%s", code, chkOut)
	}

	fp.onCreate = func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 120, Arch: "amd64"}
		return nil
	}
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
		t.Fatalf("new --machine e2b with [machines.e2b]: %v", err)
	}
	if len(fp.reqs) < 2 {
		t.Fatalf("expected 2 create requests, got %d", len(fp.reqs))
	}
	gotReq := fp.reqs[1]
	if gotReq.TokenCommand != "echo key" || gotReq.Template != "custom-tpl" {
		t.Fatalf("forwarded req = %+v", gotReq)
	}

	// Unknown key under [machines.e2b] fails config check.
	writeTestSettings(t, "[machines.e2b]\nbogus = \"x\"\n")
	_, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code == 0 {
		t.Fatal("config check accepted unknown key under [machines.e2b]")
	}
}

func TestNewMachineCreatePrepareRootStepAndRM(t *testing.T) {
	var capturedNew api.NewArgs
	var created *fakeE2BMachine
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		// First probe requires a root step (userns-apparmor); after sudo -n /bin/sh -s
		// runs without prompting, the refreshed probe reports gvisor OK.
		m.tr.Answers["sandbox.probe"] = api.CapProbe{
			OS: "linux", Arch: "amd64", Kernel: "6.1.0",
			User: "user", UserNS: false, UserNSRestricted: true,
			Sudo: true, SudoPasswordless: true,
			MemTotal: 4 << 30, MemForSessions: 3 << 30,
		}
		m.tr.onRootStep = func() {
			m.tr.SetAnswer("sandbox.probe", gvisorProbe())
		}
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{
			Level: api.LevelGVisor, Driver: "gvisor", BootMS: 180, Arch: "amd64", MemTotal: 4 << 30,
		}
		m.tr.OnNew = func(a api.NewArgs) {
			capturedNew = a
		}
		return nil
	})

	_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	if err != nil {
		t.Fatalf("new --machine e2b: %v\n%s", err, stderr)
	}
	if created == nil {
		t.Fatal("machine was not created")
	}
	if len(created.tr.rootCmds) != 1 || created.tr.rootCmds[0] != "sudo -n /bin/sh -s" {
		t.Fatalf("rootCmds = %q, want [sudo -n /bin/sh -s]", created.tr.rootCmds)
	}
	if !strings.Contains(created.tr.rootStdins[0], "bwrap-userns-restrict") {
		t.Fatalf("root stdin lacked AppArmor step:\n%s", created.tr.rootStdins[0])
	}
	if capturedNew.Wall != api.LevelGVisor || capturedNew.Downgrade {
		t.Fatalf("new wall = %q downgrade=%v, want gvisor/false", capturedNew.Wall, capturedNew.Downgrade)
	}

	h, err := client.FindHost("m-work")
	if err != nil {
		t.Fatalf("FindHost(m-work): %v", err)
	}
	if h.Trusted || !h.IsSessionMachine() || h.Machine.Session != "work" || h.Machine.SessionID != "abcd2342" || h.WallFloor != api.LevelGVisor {
		t.Fatalf("saved host = %+v, machine = %+v", h, h.Machine)
	}

	// `host ls` marks the row `machine` and `host ls --json` includes session + session_id.
	lsOut, _, err := runRootCLI(t, "host", "ls")
	if err != nil {
		t.Fatalf("host ls: %v", err)
	}
	if !strings.Contains(lsOut, "m-work") || !strings.Contains(lsOut, "machine") || !strings.Contains(lsOut, "untrusted") {
		t.Fatalf("host ls output lacked machine marker:\n%s", lsOut)
	}
	jsonOut, _, err := runRootCLI(t, "host", "ls", "--json")
	if err != nil {
		t.Fatalf("host ls --json: %v", err)
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &listed); err != nil || len(listed) != 1 {
		t.Fatalf("host ls --json = %s, err = %v", jsonOut, err)
	}
	mach, _ := listed[0]["machine"].(map[string]any)
	if mach["session"] != "work" || mach["session_id"] != "abcd2342" {
		t.Fatalf("host ls --json machine = %+v", mach)
	}

	// Expose live session for rm; first simulate a refused delete check.
	created.tr.SetSessions([]client.Session{{ID: "abcd2342", Name: "work", Agent: "shell", Alive: true}})
	created.tr.Fail("delete", &proto.Error{Code: "unpulled_commits", Message: "session has unpulled commits"})
	if _, _, err := runRootCLI(t, "rm", "-y", "m-work/work"); err == nil {
		t.Fatal("rm succeeded despite refused delete RPC")
	}
	if created.stateNow() != client.MachineRunning {
		t.Fatalf("machine state after refused rm = %q, want running", created.stateNow())
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatalf("host m-work was forgotten after refused rm: %v", err)
	}

	// Now allow delete: rm --json deletes the session, destroys the machine, forgets m-work, and prints valid JSON.
	created.tr.Fail("delete", nil)
	created.tr.Answers["delete"] = api.DeleteResult{Deleted: true}
	rmOut, rmErrOut, err := runRootCLI(t, "rm", "-y", "--json", "m-work/work")
	if err != nil {
		t.Fatalf("rm -y --json m-work/work: %v\n%s", err, rmErrOut)
	}
	if err := schema.ValidateCLIOutput("rm", []byte(rmOut)); err != nil {
		t.Fatalf("rm -y --json schema: %v\n%s", err, rmOut)
	}
	var rmJSON schema.RemoveResult
	if err := json.Unmarshal([]byte(rmOut), &rmJSON); err != nil || rmJSON.Host != "m-work" || !rmJSON.Deleted || rmJSON.ID != "abcd2342" {
		t.Fatalf("rm --json stdout = %q, decoded = %+v, err = %v", rmOut, rmJSON, err)
	}
	if created.stateNow() != client.MachineMissing {
		t.Fatalf("machine state after rm = %q, want missing", created.stateNow())
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work still present after rm")
	}
}

func TestNewMachineDowngradeRule(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe api.CapProbe
		level string
	}{
		{"process", processOnlyProbe(), api.LevelProcess},
		{"none", noneOnlyProbe(), api.LevelNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var machines []*fakeE2BMachine
			var captured api.NewArgs
			newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
				machines = append(machines, m)
				m.tr.Answers["sandbox.probe"] = tc.probe
				if tc.level != api.LevelNone {
					m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: tc.level, Driver: tc.level, BootMS: 50, Arch: "amd64"}
				}
				m.tr.OnNew = func(a api.NewArgs) { captured = a }
				return nil
			})

			// Without --downgrade: refused, machine destroyed, host forgotten.
			_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != "wall_floor" || ue.Kind != client.KindRefused {
				t.Fatalf("without --downgrade err = %#v, want wall_floor", err)
			}
			if !strings.Contains(ue.Hint, "--machine e2b --downgrade") {
				t.Errorf("hint = %q, want --machine e2b --downgrade", ue.Hint)
			}
			if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
				t.Fatalf("refused machine was not destroyed: %+v", machines)
			}
			if _, err := client.FindHost("m-work"); err == nil {
				t.Fatal("m-work left in hosts.toml after wall_floor refusal")
			}

			// With --downgrade: starts at probed level and records DowngradedFrom=gvisor.
			if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--downgrade", "--detach"); err != nil {
				t.Fatalf("with --downgrade: %v", err)
			}
			if captured.Wall != tc.level || !captured.Downgrade || captured.DowngradedFrom != api.LevelGVisor {
				t.Fatalf("new args = wall:%q downgrade:%v from:%q, want %s/true/gvisor",
					captured.Wall, captured.Downgrade, captured.DowngradedFrom, tc.level)
			}
		})
	}
}

func TestNewMachineSecretsExposedOnly(t *testing.T) {
	var machines []*fakeE2BMachine
	var captured api.NewArgs
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		machines = append(machines, m)
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 80, Arch: "amd64"}
		m.tr.OnNew = func(a api.NewArgs) { captured = a }
		return nil
	})
	marker := filepath.Join(t.TempDir(), "ran")
	writeTestSettings(t, fmt.Sprintf(`
[secrets.DISALLOWED]
run = "touch %s && echo nope"

[secrets.ALLOWED_BOUND]
run = "echo secret-val"
hosts = ["api.example.com"]
on_hosts = ["e2b"]
`, marker))

	// Disallowed secret refuses, rolls back machine, and never executes its command.
	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--secret", "DISALLOWED", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("disallowed secret err = %#v, want grant_refused", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("disallowed secret command ran")
	}
	if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
		t.Fatalf("machine not rolled back after secret refusal")
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work left after secret refusal")
	}

	// Allowed secret reaches the machine only as an exposed secret (Q22).
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--secret", "ALLOWED_BOUND", "--detach"); err != nil {
		t.Fatalf("allowed secret: %v", err)
	}
	if !slices.Equal(captured.ExposedSecrets, []string{"ALLOWED_BOUND"}) {
		t.Fatalf("ExposedSecrets = %v, want [ALLOWED_BOUND]", captured.ExposedSecrets)
	}
	if len(captured.SecretBinds) != 0 {
		t.Fatalf("SecretBinds = %+v, want empty on per-session machine", captured.SecretBinds)
	}
	if string(captured.Secrets["ALLOWED_BOUND"]) != "secret-val" {
		t.Fatalf("Secrets = %+v", captured.Secrets)
	}
}

func assertJSONOnlyStderr(t *testing.T, stderr string) []string {
	t.Helper()
	var lines []string
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("non-JSON line on stderr under --json: %q\nfull stderr:\n%s", line, stderr)
		}
		lines = append(lines, line)
	}
	return lines
}

func TestNewMachineJSONStderrContract(t *testing.T) {
	t.Run("clean detach --json writes zero lines to stderr", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, req provider.Request, m *fakeE2BMachine) error {
			if req.Out != nil {
				_, _ = fmt.Fprintln(req.Out, "  Created the sandbox e2b-sb-1")
			}
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
			return nil
		})
		stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "clean", "--detach", "--json")
		if err != nil {
			t.Fatalf("new --machine e2b --detach --json: %v\nstderr:\n%s", err, stderr)
		}
		if err := schema.ValidateCLIOutput("session", []byte(stdout)); err != nil {
			t.Fatalf("new --json schema: %v\n%s", err, stdout)
		}
		if lines := assertJSONOnlyStderr(t, stderr); len(lines) != 0 {
			t.Fatalf("expected empty stderr on clean --json start, got %q", lines)
		}
	})

	t.Run("rollback destroy failure under --json emits machine_leftover warning JSON", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, req provider.Request, m *fakeE2BMachine) error {
			if req.Out != nil {
				_, _ = fmt.Fprintln(req.Out, "  Created the sandbox e2b-sb-1")
			}
			m.destroyErr = errors.New("api unreachable")
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
			m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "boom"})
			return nil
		})
		_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "leftover", "--detach", "--json")
		if err == nil {
			t.Fatal("expected start failure")
		}
		lines := assertJSONOnlyStderr(t, stderr)
		foundLeftover := false
		for _, line := range lines {
			var wl schema.WarningLine
			if err := json.Unmarshal([]byte(line), &wl); err == nil && wl.Warning.Code == "machine_leftover" {
				foundLeftover = true
				if !strings.Contains(wl.Warning.Message, "host rm m-leftover --destroy") {
					t.Errorf("machine_leftover message = %q, want host rm hint", wl.Warning.Message)
				}
			}
		}
		if !foundLeftover {
			t.Fatalf("expected machine_leftover JSON warning on stderr, got:\n%s", stderr)
		}
	})
}

func TestNewMachineHonoursSetOverrideForPreStagedResources(t *testing.T) {
	created := 0
	stopSentinel := errors.New("reached provider create after pre-staging")
	newFakeE2BProvider(t, func(_ int, _ provider.Request, _ *fakeE2BMachine) error {
		created++
		return stopSentinel
	})
	if err := os.MkdirAll(filepath.Dir(client.SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	// Global copy_max is 1K, which would reject our 2 KiB --copy file unless
	// runNewMachine applies --set sandbox.copy_max=64K before staging.
	if err := os.WriteFile(client.SettingsPath(), []byte("[sandbox]\ncopy_max = \"1K\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(src, []byte(strings.Repeat("a", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "copyfail", "--copy", src+":/work/payload.txt", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("without --set override err = %#v, want cp_too_big", err)
	}
	if created != 0 {
		t.Fatalf("provider Create called %d times before pre-stage failure, want 0", created)
	}

	_, _, err = runRootCLI(t, "new", "--machine", "e2b", "--name", "copyok", "--copy", src+":/work/payload.txt", "--set", "sandbox.copy_max=64K", "--detach")
	if !errors.Is(err, stopSentinel) || created != 1 {
		t.Fatalf("with --set sandbox.copy_max=64K: err=%v created=%d, want stopSentinel and created=1", err, created)
	}
}
