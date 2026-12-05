package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestHostPrepareCommandSeparateAccountsPrint(t *testing.T) {
	launchSHA := strings.Repeat("c", 64)
	stagedPath := "/home/me/.local/share/" + brand.Name + "/artefacts/sha256/" + launchSHA
	artefactDir := "/home/me/.local/share/" + brand.Name + "/artefacts/sha256"

	t.Run("stages launcher via runtime manifest and prints hardened root script", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{
					{
						Kind:   "launch",
						Name:   brand.LaunchBinary,
						Arch:   "arm64",
						SHA256: launchSHA,
						Size:   4096,
						URL:    "https://example.invalid/" + brand.LaunchBinary + "-linux-arm64",
					},
				},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })

		releaseReachable := true
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				ReleaseReachable: &releaseReachable,
				MemTotal:         16 << 30, MemForSessions: 12 << 30,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{},
				ArtefactDir: artefactDir,
			},
			"runtime.fetch": api.RuntimeInstallResult{
				Runtime: "2026.11.0",
				Installed: []api.RuntimeInstalledFile{
					{Kind: "launch", Name: brand.LaunchBinary, SHA256: launchSHA, Size: 4096, Path: stagedPath},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 420, Arch: "arm64", MemTotal: 16 << 30,
			},
		}

		h := client.Host{Name: "acctbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-acct"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := mainRun(t, "host", "prepare", "acctbox", "--separate-accounts", "--root-step", "print", "--yes")
		if code != 0 {
			t.Fatalf("host prepare --separate-accounts --root-step print exited %d:\n%s", code, errOut)
		}
		scriptPath := filepath.Join(tmp, brand.Name+"-root-acctbox.sh")
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read printed root script: %v", err)
		}
		script := string(raw)
		for _, want := range []string{
			"1/2 slots",
			"2/2 launcher",
			"install -m 0600 -o root -g root '" + stagedPath + "'",
			"sha256sum -c",
			launchSHA,
			`/usr/local/libexec/` + brand.Name + `/launch ""`,
			`/etc/sudoers.d/` + brand.Name + `-me`,
			"visudo",
			"__ROOT_STEP_DONE__",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("printed root script lacks %q:\n%s", want, script)
			}
		}
		_, undoRest, ok := strings.Cut(script, "# undo launcher\n")
		if !ok {
			t.Fatalf("printed script lacks # undo launcher section:\n%s", script)
		}
		sudoIdx := strings.Index(undoRest, "/etc/sudoers.d/"+brand.Name+"-me")
		keepIdx := strings.Index(undoRest, "_keep_launcher")
		binIdx := strings.Index(undoRest, "/usr/local/libexec/"+brand.Name+"/launch")
		undoSlotsIdx := strings.Index(undoRest, "# undo slots")
		if sudoIdx < 0 || keepIdx < 0 || binIdx < 0 || undoSlotsIdx < 0 || sudoIdx >= keepIdx || keepIdx >= binIdx || binIdx >= undoSlotsIdx {
			t.Errorf("undo in printed script must remove sudoers line, check other users, remove launcher binary, then undo slots:\n%s", undoRest)
		}
		saved, err := client.FindHost("acctbox")
		if err != nil || saved.WallFloor != api.LevelMicroVM || saved.Prepared == nil {
			t.Fatalf("saved host = %+v (err=%v)", saved, err)
		}
	})

	t.Run("reuses already-cached launcher path from runtime.status ArtefactDir", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{
					{
						Kind:   "launch",
						Name:   brand.LaunchBinary,
						Arch:   "arm64",
						SHA256: launchSHA,
						Size:   4096,
						URL:    "https://example.invalid/" + brand.LaunchBinary + "-linux-arm64",
					},
				},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })

		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{launchSHA: 4096},
				ArtefactDir: artefactDir,
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 420, Arch: "arm64",
			},
		}
		h := client.Host{Name: "cachedbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-cached"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "cachedbox", "--separate-accounts", "--root-step", "print", "--yes")
		if code != 0 {
			t.Fatalf("cachedbox prepare exited %d:\n%s", code, errOut)
		}
		raw, err := os.ReadFile(filepath.Join(tmp, brand.Name+"-root-cachedbox.sh"))
		if err != nil {
			t.Fatalf("read printed root script: %v", err)
		}
		if !strings.Contains(string(raw), stagedPath) || !strings.Contains(string(raw), launchSHA) {
			t.Fatalf("script missing cached staged path or sha256:\n%s", string(raw))
		}
	})

	t.Run("fails cleanly when manifest lacks signed launcher for arch", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
		}
		h := client.Host{Name: "nolaunch", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-nl"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "nolaunch", "--separate-accounts", "--root-step", "print", "--yes")
		if code == 0 {
			t.Fatal("host prepare --separate-accounts without launch manifest item succeeded, want failure")
		}
		if !strings.Contains(errOut, "not available in this release build") ||
			!strings.Contains(errOut, "outside security review") ||
			!strings.Contains(errOut, "Try:") ||
			!strings.Contains(errOut, "Omit --separate-accounts") ||
			strings.Contains(errOut, "Use a release build that ships") {
			t.Errorf("unexpected error output:\n%s", errOut)
		}
		if _, err := os.Stat(filepath.Join(tmp, brand.Name+"-root-nolaunch.sh")); !os.IsNotExist(err) {
			t.Errorf("script should not have been written when launcher is unavailable")
		}
	})

	// Verify completions on host prepare flags and invalid flag combinations.
	out, compErr, err := runApart(t, cobra.ShellCompRequestCmd, "host", "prepare", "--root-step", "")
	if err != nil {
		t.Fatalf("__complete host prepare --root-step: %v\nstderr: %s", err, compErr)
	}
	for _, want := range []string{"run\t", "print\t", "skip\t", ":4\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("__complete host prepare --root-step missing %q in:\n%s", want, out)
		}
	}
	if got, badCode := lineErr(t, "host", "add", "mybox", "--no-sandbox", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--no-sandbox cannot be combined") {
		t.Errorf("--no-sandbox --separate-accounts: exit %d\n%s", badCode, got)
	}
	if got, badCode := lineErr(t, "host", "add", "--local", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--separate-accounts") {
		t.Errorf("--local --separate-accounts: exit %d\n%s", badCode, got)
	}
	if got, badCode := lineErr(t, "host", "add", "mybox", "--account-script", "print", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--account-script") {
		t.Errorf("--account-script --separate-accounts: exit %d\n%s", badCode, got)
	}
}

func TestHostPrepareReprobesSavedFloorWithoutFloorFlag(t *testing.T) {
	t.Run("saved process floor upgrades to microvm when KVM is unlocked", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		kvmLocked := api.CapProbe{
			OS: "linux", Arch: "amd64", Kernel: "6.12.0",
			User: "me", UserManager: true, Linger: true, HasSetfacl: true,
			Sudo: true, SudoPasswordless: true,
			KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
			Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
			Walls: []api.WallProbe{
				{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
				{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
			},
		}
		kvmReady := kvmLocked
		kvmReady.KVM.Usable = true
		kvmReady.KVM.InGroup = true
		kvmReady.Walls = []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		}
		applied := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "/usr/bin/sudo -n /bin/sh -c") && strings.Contains(remote, "usermod -aG kvm me") {
				applied = true
			}
		}
		tr.Answers = map[string]any{
			"sandbox.probe": kvmLocked,
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 450, Arch: "amd64",
			},
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && applied {
				tr.SetAnswer("sandbox.probe", kvmReady)
			}
		}
		h := client.Host{
			Name:      "upbox",
			Trusted:   true,
			WallFloor: api.LevelProcess,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-up"},
		}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "upbox", "--root-step", "run", "--yes")
		if code != 0 {
			t.Fatalf("host prepare upbox exited %d:\n%s", code, errOut)
		}
		saved, err := client.FindHost("upbox")
		if err != nil || saved.WallFloor != api.LevelMicroVM {
			t.Fatalf("saved WallFloor = %q (err=%v), want microvm", saved.WallFloor, err)
		}
	})

	t.Run("saved microvm floor re-probes to process when KVM is unavailable", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM:   api.KVM{Present: false},
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				Walls: []api.WallProbe{
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "process", BootMS: 90, Arch: "amd64",
			},
		}
		h := client.Host{
			Name:      "downbox",
			Trusted:   true,
			WallFloor: api.LevelMicroVM,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-down"},
		}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "downbox", "--yes")
		if code != 0 {
			t.Fatalf("host prepare downbox exited %d:\n%s", code, errOut)
		}
		saved, err := client.FindHost("downbox")
		if err != nil || saved.WallFloor != api.LevelProcess {
			t.Fatalf("saved WallFloor = %q (err=%v), want process", saved.WallFloor, err)
		}
	})
}

func TestHostPrepareRootStepEdgeCases(t *testing.T) {
	t.Run("old helper without sandbox fails host prepare with wall_helper_old", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{}
		h := client.Host{Name: "oldbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-old"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "oldbox", "--yes")
		if code == 0 {
			t.Fatal("host prepare on old helper succeeded, want failure")
		}
		if !strings.Contains(errOut, "too old for sandbox prepare") || !strings.Contains(errOut, brand.Name+" host upgrade oldbox") {
			t.Errorf("unexpected error output:\n%s", errOut)
		}
	})

	t.Run("no sudo reports no_sudo before sudo_password_required and preserves host prepare hint", func(t *testing.T) {
		launchSHA := strings.Repeat("d", 64)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{{
					Kind: "launch", Name: brand.LaunchBinary, Arch: "arm64",
					SHA256: launchSHA, Size: 1024, URL: "https://example.invalid/launch",
				}},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				Sudo: false, SudoPasswordless: false,
				KVM: api.KVM{Present: true, Usable: true},
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{launchSHA: 1024},
				ArtefactDir: "/home/me/.local/share/" + brand.Name + "/artefacts/sha256",
			},
		}
		h := client.Host{Name: "nosudobox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-nosudo"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "nosudobox", "--separate-accounts", "--root-step", "run", "--yes")
		if code == 0 {
			t.Fatal("host prepare --root-step run without sudo succeeded, want no_sudo failure")
		}
		if !strings.Contains(errOut, "has no sudo") {
			t.Errorf("expected no_sudo message (not password_required), got:\n%s", errOut)
		}
		wantHint := brand.Name + " host prepare nosudobox --separate-accounts --root-step print"
		if !strings.Contains(errOut, wantHint) {
			t.Errorf("error hint missing %q:\n%s", wantHint, errOut)
		}
	})

	t.Run("untrusted and shared hosts refuse --yes --root-step run even in interactive TTY", func(t *testing.T) {
		ctx := context.Background()
		var outBuf, promptOut bytes.Buffer
		pr := &prompter{in: strings.NewReader("sharedbox\n"), out: &promptOut, on: true}
		req := engine.AddHostRequest{CommandName: "host prepare", SeparateAccounts: true, RootStepMode: "run", InstallYes: true, Interactive: pr.on}
		obs := hostAddObserver(&outBuf, pr, nil, nil)
		plan := client.RootStepPlan{ScriptSHA256: strings.Repeat("e", 64)}

		untrusted := &client.Host{Name: "untrustedbox", Trusted: false}
		shown := false
		ok, err := engine.ConfirmUntrustedRootStep(ctx, untrusted, engine.RootStepPrintHint(untrusted.Name, req), req.Interactive, req.InstallYes, plan, &shown, obs)
		var ue *client.UserError
		if ok || !errors.As(err, &ue) || ue.Code != "root_step_refused" || exitCode(ue.Kind) != 5 {
			t.Fatalf("untrusted --yes = (%v, %v), want (false, root_step_refused exit 5)", ok, err)
		}
		if !strings.Contains(ue.Msg, "is untrusted") || !strings.Contains(ue.Hint, "--separate-accounts --root-step print") {
			t.Errorf("unexpected untrusted refusal: msg=%q hint=%q", ue.Msg, ue.Hint)
		}
		if promptOut.Len() != 0 {
			t.Errorf("untrusted --yes should not prompt interactively, wrote: %q", promptOut.String())
		}

		shared := &client.Host{Name: "sharedbox", Trusted: false, Labels: map[string]string{"tier": "shared"}}
		shown = false
		ok, err = engine.ConfirmUntrustedRootStep(ctx, shared, engine.RootStepPrintHint(shared.Name, req), req.Interactive, req.InstallYes, plan, &shown, obs)
		if ok || !errors.As(err, &ue) || ue.Code != "root_step_refused" || exitCode(ue.Kind) != 5 {
			t.Fatalf("shared --yes = (%v, %v), want (false, root_step_refused exit 5)", ok, err)
		}
		if !strings.Contains(ue.Msg, "is a shared host") {
			t.Errorf("shared host refusal should say 'is a shared host', got: %q", ue.Msg)
		}
	})

	t.Run("printAddRootStepPlan indents multi-line commands and undo lines", func(t *testing.T) {
		var buf bytes.Buffer
		plan := client.RootStepPlan{
			Steps: []client.RootStepItem{{
				ID:      "launcher",
				Command: "line1\nline2",
				Why:     "install launcher.",
				Undo:    "undo1\nundo2",
			}},
			ScriptSHA256: strings.Repeat("e", 64),
		}
		printAddRootStepPlan(&buf, "mybox", plan)
		got := buf.String()
		if !strings.Contains(got, "  1 launcher         line1\n                     line2\n") {
			t.Errorf("multi-line command not indented properly:\n%s", got)
		}
		if !strings.Contains(got, "                     Undo: undo1\n                           undo2\n") {
			t.Errorf("multi-line undo not indented properly:\n%s", got)
		}
	})
}

func TestSeparateAccountsOwnAccountLabels(t *testing.T) {
	p := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0",
		User: "me", UserManager: true, Linger: true,
		KVM:              api.KVM{Present: true, Usable: true},
		SeparateAccounts: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
		},
	}
	var withOwn, hints bytes.Buffer
	printSandboxesBlock(&withOwn, &hints, "slotbox", p, "")
	if !strings.Contains(withOwn.String(), "Level now: microvm (own account).") {
		t.Errorf("printSandboxesBlock(SeparateAccounts=true) missing own account label:\n%s", withOwn.String())
	}

	p.SeparateAccounts = false
	var withoutOwn bytes.Buffer
	printSandboxesBlock(&withoutOwn, &hints, "plainbox", p, "")
	if strings.Contains(withoutOwn.String(), "own account") || !strings.Contains(withoutOwn.String(), "Level now: microvm.") {
		t.Errorf("printSandboxesBlock(SeparateAccounts=false) unexpected output:\n%s", withoutOwn.String())
	}

	if got := showSandbox(&api.WallInfo{Level: api.LevelMicroVM, OwnAccount: true}, ""); got != "microvm (own account)" {
		t.Errorf("showSandbox(own account) = %q, want %q", got, "microvm (own account)")
	}
	if got := showSandbox(&api.WallInfo{Level: api.LevelMicroVM, OwnAccount: false}, ""); got != "microvm" {
		t.Errorf("showSandbox(default) = %q, want %q", got, "microvm")
	}
	mapped := engine.MapWall(&api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, Slot: brand.Name + "-s03"})
	if mapped == nil || !mapped.OwnAccount || mapped.Slot != brand.Name+"-s03" {
		t.Errorf("engine.MapWall = %+v, want OwnAccount=true Slot=%s-s03", mapped, brand.Name)
	}
}
