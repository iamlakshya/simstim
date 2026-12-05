package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/grant"
)

type failingOutWriter struct{ err error }

func (w failingOutWriter) Write([]byte) (int, error) { return 0, w.err }

func TestStdoutPrintersPropagateWriteErrors(t *testing.T) {
	boom := errors.New("stdout write failed")
	failOut := failingOutWriter{err: boom}

	// 1. printHostDoctorReport
	if err := printHostDoctorReport(&IOStreams{Out: failOut, ErrOut: &bytes.Buffer{}}, client.Host{Name: "box"}, client.HostInfo{OS: "linux", Arch: "amd64"}); !errors.Is(err, boom) {
		t.Errorf("printHostDoctorReport = %v, want %v", err, boom)
	}

	// 2. printHostTestReport
	if err := printHostTestReport(failOut, client.LinkReport{Host: "box", RoundTripMS: 10, Verdict: client.LinkVerdict{Summary: "ok"}}, 5*time.Millisecond); !errors.Is(err, boom) {
		t.Errorf("printHostTestReport = %v, want %v", err, boom)
	}

	// 3. printSessionsWithDrift
	if err := printSessionsWithDrift(failOut, false, []hostSessions{{Host: "box"}}, nil, nil); !errors.Is(err, boom) {
		t.Errorf("printSessionsWithDrift = %v, want %v", err, boom)
	}

	// 4. emitPolicyCheckDecision
	cmd := &cobra.Command{Use: "check"}
	attachIO(cmd, &IOStreams{Out: failOut, ErrOut: &bytes.Buffer{}})
	if err := emitPolicyCheckDecision(cmd, grant.Decision{Action: "allow", Layer: "preset:balanced"}, false); !errors.Is(err, boom) {
		t.Errorf("emitPolicyCheckDecision = %v, want %v", err, boom)
	}

	// 5. host show, host restore, logs snapshot, ls, policy learn, doctor via MainWithIO with failing stdout.
	_, tr := withFake(t, []client.Session{{ID: "k2m4", Name: "app", Agent: "claude", State: api.StateWorking, Alive: true, Cwd: "/work"}})
	tr.Features = []string{api.FeatureLogs, api.FeaturePolicy, api.FeaturePolicyLog}
	tr.Answers = map[string]any{
		api.OpLogs: api.SessionLogsResult{
			Entries: []api.SessionLogEntry{{Time: time.Now().UTC().Format(time.RFC3339), Source: "holder", Level: "info", Message: "hello"}},
		},
		api.OpRestore: []api.RestoreResult{{ID: "k2m4", Name: "app", Action: "restarted"}},
		api.OpPolicyLog: api.PolicyLogResult{
			Session: "k2m4",
			Entries: []api.PolicyLogEntry{{
				Time:    time.Now().UTC().Format(time.RFC3339),
				Event:   "egress",
				Door:    "net",
				Session: "k2m4",
				Detail:  `{"kind":"net","host":"api.learn.example","port":443,"decision":"allow-unknown","rule":"unknown:allow"}`,
			}},
		},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{
		{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}},
	}); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"logs", "box/app"},
		{"ls", "box"},
		{"host", "show", "box"},
		{"host", "restore", "box"},
		{"policy", "learn", "box/app", "--all", "--dry-run"},
		{"doctor"},
	} {
		var errBuf bytes.Buffer
		code := MainWithIO(args, &IOStreams{In: bytes.NewReader(nil), Out: failOut, ErrOut: &errBuf})
		if code == 0 {
			t.Errorf("%v with failing stdout exited 0, want non-zero", args)
		}
	}
}

func TestHostTestInvalidHostSamplesHintUsesPlaceholder(t *testing.T) {
	for _, bad := range []string{"box; id", "bad host", "-dash"} {
		got, code := lineErr(t, "host", "test", "--samples", "0", "--", bad)
		if code != 2 {
			t.Fatalf("host test --samples 0 -- %q: exit %d, want 2\n%s", bad, code, got)
		}
		wantHint := brand.Name + " host test <host> --samples 50"
		if !strings.Contains(got, wantHint) || strings.Contains(got, bad) {
			t.Errorf("host test --samples 0 -- %q hint = %q, want %q without echoing invalid host", bad, got, wantHint)
		}
	}
}

func TestHostSandboxProseTryHintsCapitalisedWithFullStop(t *testing.T) {
	var rows, hints bytes.Buffer
	printKVMLines(&rows, &hints, "", api.CapProbe{
		User: "me",
		KVM:  api.KVM{Present: true, Usable: false, InGroup: true, InGroupNow: false},
	})
	printProcessWallLines(&rows, &hints, api.CapProbe{OS: "darwin"})
	printProcessWallLines(&rows, &hints, api.CapProbe{
		OS:          "linux",
		Kernel:      "5.10.0",
		Bwrap:       false,
		LandlockABI: 0,
		Seccomp:     false,
		UserNS:      false,
	})
	for _, want := range []string{
		"Try: Reconnect or restart your login session on the host.",
		"Try: Use a Linux host, or run inside a Lima VM on macOS.",
		"Try: Install the bubblewrap package.",
		"Try: Upgrade the host kernel to Linux 5.13 or later.",
		"Try: Boot a Linux 5.13 or later kernel with Landlock enabled.",
		"Try: Run on a Linux host with CONFIG_SECCOMP_FILTER enabled.",
		"Try: Enable unprivileged user namespaces on this host.",
	} {
		if !strings.Contains(hints.String(), want) {
			t.Errorf("hints missing %q:\n%s", want, hints.String())
		}
	}
}

func TestHelpGroupsReturnsDeepCopy(t *testing.T) {
	orig := HelpGroups()
	firstID := orig[0].ID
	firstCmd := orig[0].Commands[0]

	orig[0].ID = "mutated"
	orig[0].Commands[0] = "mutated-cmd"

	again := HelpGroups()
	if again[0].ID != firstID || again[0].Commands[0] != firstCmd {
		t.Fatalf("HelpGroups mutated global state: got (%q, %q), want (%q, %q)",
			again[0].ID, again[0].Commands[0], firstID, firstCmd)
	}
}

func TestLocalHooksMirrorPlanCleansResourcesOnce(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "staged.tmp")
	if err := os.WriteFile(tmp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupCalls := 0
	origPlan := &localMirrorPlan{
		Cwd:       "/work",
		Resources: &engine.StartSessionResources{},
		Cleanup:   func() { cleanupCalls++ },
	}
	hooks := localSessionHooks{
		PrepareMirror: func(context.Context, *cobra.Command, client.Host, client.Settings, agents.Agent, string) (*localMirrorPlan, error) {
			return origPlan, nil
		},
	}
	engHooks := hooks.toEngine(&cobra.Command{Use: "run"})
	plan, err := engHooks.PrepareMirror(context.Background(), nil, client.Host{Name: "box"}, client.Settings{}, agents.Agent{Kind: "claude"}, t.TempDir())
	if err != nil || plan != origPlan {
		t.Fatalf("PrepareMirror = (%v, %v), want exact plan pointer %p", plan, err, origPlan)
	}
	plan.CleanupPlan()
	if cleanupCalls != 1 {
		t.Fatalf("Cleanup called %d times, want 1", cleanupCalls)
	}
}
