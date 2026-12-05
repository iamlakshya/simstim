package client_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func rewriteLauncherScriptForRoot(root, sc string) string {
	sc = strings.ReplaceAll(sc, "/var/lib/"+brand.Name, filepath.Join(root, "var", "lib", brand.Name))
	sc = strings.ReplaceAll(sc, launch.InstallDir(), filepath.Join(root, "usr", "local", "libexec", brand.Name))
	sc = strings.ReplaceAll(sc, "/etc/sudoers.d", filepath.Join(root, "etc", "sudoers.d"))
	sc = strings.ReplaceAll(sc, " -o root -g root", "")
	sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
	if _, err := os.Stat("/usr/sbin/visudo"); err != nil {
		if _, perr := exec.LookPath("visudo"); perr != nil {
			sc = strings.ReplaceAll(sc, "_visudo=visudo", "_visudo=true")
		}
	}
	return sc
}

func TestBuildRootScriptRejectsUnknownStepIDs(t *testing.T) {
	// `slots` (H18) and `launcher` (H17, with a valid 64-char SHA-256) are
	// accepted; unhashed installs and arbitrary IDs are refused.
	validSHA := strings.Repeat("a", 64)
	if _, err := client.LauncherRootStep("me", "", ""); err == nil {
		t.Fatal("LauncherRootStep(empty sha256) succeeded, want error")
	}
	st, err := client.LauncherRootStep("me", "", validSHA)
	if err != nil {
		t.Fatalf("LauncherRootStep: %v", err)
	}
	slotsStep, err := client.SlotsRootStep("me")
	if err != nil {
		t.Fatalf("SlotsRootStep: %v", err)
	}
	if _, _, _, err := client.BuildRootScript("me", []client.RootStepItem{slotsStep, st}); err != nil {
		t.Fatalf("BuildRootScript(slots, launcher) failed: %v", err)
	}
	if _, err := client.SlotsRootStep("root"); err == nil {
		t.Error("SlotsRootStep(root) succeeded, want error")
	}
	for _, bad := range []string{"", "evil", "../launcher", "kvm_acl"} {
		if _, _, _, err := client.BuildRootScript("me", []client.RootStepItem{{ID: bad, Command: "true", Undo: "true"}}); err == nil {
			t.Errorf("BuildRootScript(%q) succeeded, want error", bad)
		}
	}
	// Unsafe launcher source paths or bad digests are refused.
	for _, badPath := range []string{"relative/launch", "/tmp/a;id", "/tmp/../etc/passwd", "/tmp/with space"} {
		if _, err := client.LauncherRootStep("me", badPath, validSHA); err == nil {
			t.Errorf("LauncherRootStep(source=%q) succeeded, want error", badPath)
		}
	}
	if _, err := client.LauncherRootStep("me", "/tmp/launch", ""); err == nil {
		t.Error("LauncherRootStep(source without sha256) succeeded, want error")
	}
	if _, err := client.LauncherRootStep("me", "", "NOTHEX"); err == nil {
		t.Error("LauncherRootStep(invalid sha256) succeeded, want error")
	}
	if _, err := client.LauncherRootStep("me", "", strings.Repeat("A", 64)); err == nil {
		t.Error("LauncherRootStep(uppercase sha256) succeeded, want error")
	}
}

func TestPlanRootStepsSeparateAccountsLauncher(t *testing.T) {
	payload := []byte("#!/bin/sh\necho launcher\n")
	staged := "/tmp/launch.bin"
	if runtime.GOOS != "windows" {
		srcDir := t.TempDir()
		staged = filepath.Join(srcDir, "launch.bin")
		if err := os.WriteFile(staged, payload, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	p := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0",
		User: "me", UserManager: true, Linger: true,
		KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
		Walls: []api.WallProbe{{Driver: "chv", Level: api.LevelMicroVM, OK: true}},
	}
	plan, err := client.PlanRootStepsWithOptions(p, api.RuntimeStatus{}, client.RootStepOptions{
		SeparateAccounts: true,
		LauncherSource:   staged,
		LauncherSHA256:   shaHex,
	})
	if err != nil {
		t.Fatalf("PlanRootStepsWithOptions: %v", err)
	}
	if got := strings.Join(plan.StepIDs(), ","); got != "slots,launcher" {
		t.Fatalf("steps = %q, want slots,launcher", got)
	}
	wantSudoers := `me ALL=(root) NOPASSWD: ` + launch.InstallPath() + ` ""`
	if client.LauncherSudoersLine("me") != wantSudoers {
		t.Fatalf("LauncherSudoersLine = %q, want %q", client.LauncherSudoersLine("me"), wantSudoers)
	}
	if !strings.Contains(plan.Script, wantSudoers) {
		t.Fatalf("script lacks argument-less sudoers line:\n%s", plan.Script)
	}
	if !strings.Contains(plan.Script, "visudo") {
		t.Fatalf("script lacks visudo -cf check:\n%s", plan.Script)
	}
	// Verify TOCTOU ordering: allocate a unique mktemp staging file under the
	// machine-wide lock, copy 0600 BEFORE sha256sum -c, and chmod 0755 + mv -f
	// AFTER sha256sum passes, never sharing a fixed .new staging path.
	if strings.Contains(plan.Script, launch.InstallPath()+".new") || strings.Contains(plan.Script, client.LauncherSudoersPath("me")+".new") {
		t.Fatalf("script must not share fixed .new staging files:\n%s", plan.Script)
	}
	if !strings.Contains(plan.Script, "/var/lib/"+brand.Name+"/launcher.lock") || !strings.Contains(plan.UndoScript, "/var/lib/"+brand.Name+"/launcher.lock") {
		t.Fatalf("apply and undo must serialise on one host-side launcher.lock:\napply:\n%s\nundo:\n%s", plan.Script, plan.UndoScript)
	}
	mktempIdx := strings.Index(plan.Script, "_bin_tmp=$(mktemp "+client.SingleQuotePOSIX(launch.InstallPath()+".XXXXXX")+")")
	copyIdx := strings.Index(plan.Script, `install -m 0600 -o root -g root `+client.SingleQuotePOSIX(staged)+` "$_bin_tmp"`)
	hashIdx := strings.Index(plan.Script, "sha256sum -c")
	chmodIdx := strings.Index(plan.Script, `chmod 0755 "$_bin_tmp"`)
	moveIdx := strings.Index(plan.Script, `mv -f "$_bin_tmp"`)
	if mktempIdx < 0 || copyIdx < 0 || hashIdx < 0 || chmodIdx < 0 || moveIdx < 0 || mktempIdx >= copyIdx || copyIdx >= hashIdx || hashIdx >= chmodIdx || chmodIdx >= moveIdx {
		t.Fatalf("script must mktemp + install 0600 before sha256sum -c before chmod and mv:\n%s", plan.Script)
	}
	if !strings.Contains(plan.Script, "if [ -L "+client.SingleQuotePOSIX(launch.InstallDir())+" ] || [ -d "+client.SingleQuotePOSIX(launch.InstallPath())+" ]; then exit 1; fi") ||
		!strings.Contains(plan.Script, "if [ -L '/etc/sudoers.d' ] || [ -d "+client.SingleQuotePOSIX(client.LauncherSudoersPath("me"))+" ]; then exit 1; fi") {
		t.Fatalf("script missing symlink/directory destination guards:\n%s", plan.Script)
	}
	// Undo MUST remove the sudoers file BEFORE removing the launcher binary and
	// BEFORE tearing down the slot accounts / store (spec 14.4.6).
	undoLauncherIdx := strings.Index(plan.UndoScript, "# undo launcher")
	undoSlotsIdx := strings.Index(plan.UndoScript, "# undo slots")
	sudoIdx := strings.Index(plan.UndoScript, client.LauncherSudoersPath("me"))
	binIdx := strings.Index(plan.UndoScript, launch.InstallPath())
	if undoLauncherIdx < 0 || undoSlotsIdx < 0 || undoLauncherIdx >= undoSlotsIdx || sudoIdx < 0 || binIdx < 0 || sudoIdx >= binIdx {
		t.Fatalf("undo must remove sudoers line before launcher binary and slots:\n%s", plan.UndoScript)
	}
	// Both apply and undo scripts must pass POSIX sh syntax check.
	if runtime.GOOS != "windows" {
		for name, sc := range map[string]string{"apply": plan.Script, "undo": plan.UndoScript} {
			cmd := exec.Command("sh", "-n")
			cmd.Stdin = strings.NewReader(sc)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sh -n %s failed: %v\n%s\n%s", name, err, out, sc)
			}
		}
	}

	if runtime.GOOS == "linux" {
		// Execute apply + undo against a sandboxed temp root (using account shims
		// while keeping real sha256sum and visudo -cf if present).
		root := t.TempDir()
		shimState := t.TempDir()
		shims := makeFakeSlotAccountShims(t, shimState)
		env := append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"))

		applyCmd := exec.Command("sh")
		applyCmd.Env = env
		applyCmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, plan.Script))
		if out, err := applyCmd.CombinedOutput(); err != nil {
			t.Fatalf("execute rewritten slots+launcher script: %v\n%s", err, out)
		}
		gotBin, err := os.ReadFile(filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch"))
		if err != nil || string(gotBin) != string(payload) {
			t.Fatalf("installed launcher mismatch: err=%v len=%d", err, len(gotBin))
		}
		sudoFile := filepath.Join(root, "etc", "sudoers.d", brand.Name+"-me")
		gotSudo, err := os.ReadFile(sudoFile)
		if err != nil || !strings.Contains(string(gotSudo), `ALL=(root) NOPASSWD:`) || !strings.Contains(string(gotSudo), ` ""`) {
			t.Fatalf("sudoers file = %q (err=%v)", string(gotSudo), err)
		}
		if fi, err := os.Stat(sudoFile); err != nil || fi.Mode().Perm() != 0o440 {
			t.Fatalf("sudoers mode = %o (err=%v), want 0440", fi.Mode().Perm(), err)
		}
		if fi, err := os.Stat(filepath.Join(root, "var", "lib", brand.Name, "store", "incoming")); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("store/incoming stat = %v (err=%v), want mode 0700", fi, err)
		}

		undoCmd := exec.Command("sh")
		undoCmd.Env = env
		undoCmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, plan.UndoScript))
		if out, err := undoCmd.CombinedOutput(); err != nil {
			t.Fatalf("execute rewritten slots+launcher undo: %v\n%s", err, out)
		}
		for _, gone := range []string{
			sudoFile,
			filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch"),
			filepath.Join(root, "var", "lib", brand.Name, "store"),
			filepath.Join(root, "var", "lib", brand.Name, "slots"),
			filepath.Join(root, "var", "lib", brand.Name, "sessions"),
			filepath.Join(root, "var", "lib", brand.Name, "vms"),
		} {
			if _, err := os.Stat(gone); !os.IsNotExist(err) {
				t.Errorf("undo left %s behind (err=%v)", gone, err)
			}
		}
	}

	// Already applied slots+launcher steps are omitted without needing LauncherSHA256.
	p.RootSteps = []string{"slots", "launcher"}
	got, err := client.PlanRootStepsWithOptions(p, api.RuntimeStatus{}, client.RootStepOptions{SeparateAccounts: true})
	if err != nil {
		t.Fatalf("already-applied PlanRootStepsWithOptions error: %v", err)
	}
	if len(got.Steps) != 0 {
		t.Fatalf("already-applied slots+launcher were re-offered: %+v", got.Steps)
	}
	// If only launcher is applied (e.g. upgrading from H17), slots is offered.
	p.RootSteps = []string{"launcher"}
	gotSlotsOnly, err := client.PlanRootStepsWithOptions(p, api.RuntimeStatus{}, client.RootStepOptions{SeparateAccounts: true})
	if err != nil {
		t.Fatalf("slots-only PlanRootStepsWithOptions error: %v", err)
	}
	if gotIDs := strings.Join(gotSlotsOnly.StepIDs(), ","); gotIDs != "slots" {
		t.Fatalf("steps with launcher applied = %q, want slots", gotIDs)
	}
}

func TestLauncherRootStepHardeningAndMultiUserUndo(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX launcher root script execution test runs on Linux")
	}
	payload := []byte("#!/bin/sh\necho launcher-v1\n")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	// 1. In-place install (sourcePath == "") must replace via a fresh inode so
	// an attacker holding a hard link / open write fd on the pre-existing file
	// cannot modify the installed launcher afterwards.
	t.Run("fresh-inode-replaces-inplace", func(t *testing.T) {
		root := t.TempDir()
		binDir := filepath.Join(root, "usr", "local", "libexec", brand.Name)
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(binDir, "launch")
		if err := os.WriteFile(binPath, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		attackerLink := filepath.Join(root, "attacker-hardlink")
		if err := os.Link(binPath, attackerLink); err != nil {
			t.Fatal(err)
		}
		st, err := client.LauncherRootStep("alice", "", shaHex)
		if err != nil {
			t.Fatal(err)
		}
		script, _, _, err := client.BuildRootScript("alice", []client.RootStepItem{st})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh")
		cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("in-place launcher script failed: %v\n%s", err, out)
		}
		oldInfo, err := os.Stat(attackerLink)
		if err != nil {
			t.Fatal(err)
		}
		newInfo, err := os.Stat(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(oldInfo, newInfo) {
			t.Fatal("in-place launcher install mutated the existing inode instead of moving a fresh inode")
		}
	})

	// 2. Digest mismatch must fail cleanly, clean up .new, and write no sudoers rule.
	t.Run("digest-mismatch-cleans-new", func(t *testing.T) {
		root := t.TempDir()
		staged := filepath.Join(t.TempDir(), "bad.bin")
		if err := os.WriteFile(staged, []byte("wrong bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := client.LauncherRootStep("alice", staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		script, _, _, err := client.BuildRootScript("alice", []client.RootStepItem{st})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh")
		cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, script))
		if err := cmd.Run(); err == nil {
			t.Fatal("digest mismatch succeeded, want failure")
		}
		for _, path := range []string{
			filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch"),
			filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch.new"),
			filepath.Join(root, "etc", "sudoers.d", brand.Name+"-alice"),
		} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("failed digest check left %s behind (err=%v)", path, err)
			}
		}
		if left, _ := filepath.Glob(filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch.*")); len(left) > 0 {
			t.Errorf("failed digest check left temp files behind: %v", left)
		}
	})

	// 3. Symlinked install dir or directory at binary target is refused.
	t.Run("refuses-symlink-and-dir-destinations", func(t *testing.T) {
		staged := filepath.Join(t.TempDir(), "good.bin")
		if err := os.WriteFile(staged, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := client.LauncherRootStep("alice", staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		script, _, _, err := client.BuildRootScript("alice", []client.RootStepItem{st})
		if err != nil {
			t.Fatal(err)
		}

		// Case A: symlink at installDir.
		rootA := t.TempDir()
		realTarget := filepath.Join(rootA, "elsewhere")
		if err := os.MkdirAll(realTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		libexecDir := filepath.Join(rootA, "usr", "local", "libexec")
		if err := os.MkdirAll(libexecDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, filepath.Join(libexecDir, brand.Name)); err != nil {
			t.Fatal(err)
		}
		cmdA := exec.Command("sh")
		cmdA.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(rootA, script))
		if err := cmdA.Run(); err == nil {
			t.Fatal("symlinked install dir succeeded, want failure")
		}
		if _, err := os.Stat(filepath.Join(realTarget, "launch")); !os.IsNotExist(err) {
			t.Errorf("script wrote through symlinked install dir")
		}

		// Case B: directory at launch binary path.
		rootB := t.TempDir()
		if err := os.MkdirAll(filepath.Join(rootB, "usr", "local", "libexec", brand.Name, "launch"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmdB := exec.Command("sh")
		cmdB.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(rootB, script))
		if err := cmdB.Run(); err == nil {
			t.Fatal("directory at launch binary path succeeded, want failure")
		}

		// Case C: symlink at /etc/sudoers.d.
		rootC := t.TempDir()
		sudoTarget := filepath.Join(rootC, "sudo-elsewhere")
		if err := os.MkdirAll(sudoTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(rootC, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(sudoTarget, filepath.Join(rootC, "etc", "sudoers.d")); err != nil {
			t.Fatal(err)
		}
		cmdC := exec.Command("sh")
		cmdC.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(rootC, script))
		if err := cmdC.Run(); err == nil {
			t.Fatal("symlinked sudoers.d succeeded, want failure")
		}
		if _, err := os.Stat(filepath.Join(sudoTarget, brand.Name+"-alice")); !os.IsNotExist(err) {
			t.Errorf("script wrote through symlinked sudoers.d")
		}

		// Case D: symlinked source binary path.
		rootD := t.TempDir()
		srcLink := filepath.Join(t.TempDir(), "link.bin")
		if err := os.Symlink(staged, srcLink); err != nil {
			t.Fatal(err)
		}
		stLink, err := client.LauncherRootStep("alice", srcLink, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		scriptLink, _, _, err := client.BuildRootScript("alice", []client.RootStepItem{stLink})
		if err != nil {
			t.Fatal(err)
		}
		cmdD := exec.Command("sh")
		cmdD.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(rootD, scriptLink))
		if err := cmdD.Run(); err == nil {
			t.Fatal("symlinked launcher source succeeded, want failure")
		}
	})

	// 4. Multi-user undo keeps the shared binary until the last user's sudoers
	// file is removed.
	t.Run("multi-user-undo", func(t *testing.T) {
		root := t.TempDir()
		staged := filepath.Join(t.TempDir(), "launch.bin")
		if err := os.WriteFile(staged, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		makeScripts := func(user string) (string, string) {
			st, err := client.LauncherRootStep(user, staged, shaHex)
			if err != nil {
				t.Fatal(err)
			}
			apply, undo, _, err := client.BuildRootScript(user, []client.RootStepItem{st})
			if err != nil {
				t.Fatal(err)
			}
			return apply, undo
		}
		aliceApply, aliceUndo := makeScripts("alice")
		bobApply, bobUndo := makeScripts("bob")

		for name, sc := range map[string]string{"alice apply": aliceApply, "bob apply": bobApply} {
			cmd := exec.Command("sh")
			cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, sc))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s failed: %v\n%s", name, err, out)
			}
		}

		// Alice undoes: her sudoers file goes away, Bob's sudoers file and the
		// shared launcher binary MUST remain intact.
		cmdAliceUndo := exec.Command("sh")
		cmdAliceUndo.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, aliceUndo))
		if out, err := cmdAliceUndo.CombinedOutput(); err != nil {
			t.Fatalf("alice undo failed: %v\n%s", err, out)
		}
		aliceSudo := filepath.Join(root, "etc", "sudoers.d", brand.Name+"-alice")
		bobSudo := filepath.Join(root, "etc", "sudoers.d", brand.Name+"-bob")
		sharedBin := filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch")
		if _, err := os.Stat(aliceSudo); !os.IsNotExist(err) {
			t.Fatalf("alice undo left %s behind", aliceSudo)
		}
		if _, err := os.Stat(bobSudo); err != nil {
			t.Fatalf("alice undo removed bob's sudoers file: %v", err)
		}
		if _, err := os.Stat(sharedBin); err != nil {
			t.Fatalf("alice undo removed shared launcher binary while bob still uses it: %v", err)
		}

		// Bob undoes: now no sudoers drop-ins remain, so the shared binary and
		// its directory are removed cleanly.
		cmdBobUndo := exec.Command("sh")
		cmdBobUndo.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, bobUndo))
		if out, err := cmdBobUndo.CombinedOutput(); err != nil {
			t.Fatalf("bob undo failed: %v\n%s", err, out)
		}
		for _, gone := range []string{
			bobSudo,
			sharedBin,
			filepath.Join(root, "usr", "local", "libexec", brand.Name),
		} {
			if _, err := os.Stat(gone); !os.IsNotExist(err) {
				t.Errorf("bob undo left %s behind (err=%v)", gone, err)
			}
		}
	})

	// 5. Concurrent applies and undo serialise on launcher.lock and use unique temp files.
	t.Run("serialises-concurrent-apply-and-undo-under-lock", func(t *testing.T) {
		if _, err := exec.LookPath("flock"); err != nil {
			t.Skip("flock not available")
		}
		root := t.TempDir()
		staged := filepath.Join(t.TempDir(), "good.bin")
		if err := os.WriteFile(staged, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		stAlice, err := client.LauncherRootStep("alice", staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		aliceApply, aliceUndo, _, err := client.BuildRootScript("alice", []client.RootStepItem{stAlice})
		if err != nil {
			t.Fatal(err)
		}
		stBob, err := client.LauncherRootStep("bob", staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		bobApply, _, _, err := client.BuildRootScript("bob", []client.RootStepItem{stBob})
		if err != nil {
			t.Fatal(err)
		}
		// Run alice and bob apply concurrently; both must succeed without temp collisions.
		errCh := make(chan error, 2)
		for _, sc := range []string{aliceApply, bobApply} {
			go func(script string) {
				cmd := exec.Command("sh")
				cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, script))
				if out, err := cmd.CombinedOutput(); err != nil {
					errCh <- os.ErrInvalid
					t.Errorf("concurrent apply failed: %v\n%s", err, out)
					return
				}
				errCh <- nil
			}(sc)
		}
		for range 2 {
			if err := <-errCh; err != nil {
				t.FailNow()
			}
		}
		// Hold launcher.lock externally and verify undo blocks until released.
		lockFile := filepath.Join(root, "var", "lib", brand.Name, "launcher.lock")
		holder := exec.Command("flock", lockFile, "sh", "-c", "echo locked; sleep 0.3")
		stdout, err := holder.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := holder.Start(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 7)
		if _, err := stdout.Read(buf); err != nil {
			_ = holder.Process.Kill()
			t.Fatal(err)
		}
		undoDone := make(chan error, 1)
		go func() {
			cmd := exec.Command("sh")
			cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, aliceUndo))
			undoDone <- cmd.Run()
		}()
		aliceSudo := filepath.Join(root, "etc", "sudoers.d", brand.Name+"-alice")
		if _, err := os.Stat(aliceSudo); err != nil {
			t.Fatalf("alice undo removed sudoers while launcher.lock was held: %v", err)
		}
		if err := holder.Wait(); err != nil {
			t.Fatal(err)
		}
		if err := <-undoDone; err != nil {
			t.Fatalf("alice undo after lock release: %v", err)
		}
		if _, err := os.Stat(aliceSudo); !os.IsNotExist(err) {
			t.Fatalf("alice sudoers still present after undo: %v", err)
		}
	})

	// 6. Grouped launcher+slots undo must abort without running either undo
	// when acquiring launcher.lock fails (even though undo.sh runs without set -e).
	t.Run("grouped-undo-aborts-when-flock-fails", func(t *testing.T) {
		root := t.TempDir()
		staged := filepath.Join(t.TempDir(), "good.bin")
		if err := os.WriteFile(staged, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		slotsStep, err := client.SlotsRootStep("alice")
		if err != nil {
			t.Fatal(err)
		}
		launcherStep, err := client.LauncherRootStep("alice", staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		_, undoScript, _, err := client.BuildRootScript("alice", []client.RootStepItem{slotsStep, launcherStep})
		if err != nil {
			t.Fatalf("BuildRootScript: %v", err)
		}
		// Plant sentinel files that a buggy unlocked undo would delete.
		aliceSudo := filepath.Join(root, "etc", "sudoers.d", brand.Name+"-alice")
		sharedBin := filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch")
		for _, p := range []string{aliceSudo, sharedBin} {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("keep"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Shim flock to fail immediately (simulating lock timeout/contention).
		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, "flock"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh")
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		cmd.Stdin = strings.NewReader(rewriteLauncherScriptForRoot(root, undoScript))
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("grouped undo succeeded despite failing flock:\n%s", out)
		}
		for _, keep := range []string{aliceSudo, sharedBin} {
			if _, err := os.Stat(keep); err != nil {
				t.Fatalf("grouped undo deleted %s without holding launcher.lock: %v", keep, err)
			}
		}
	})
}
