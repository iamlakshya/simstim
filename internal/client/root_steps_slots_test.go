package client_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func makeFakeSlotAccountShims(t *testing.T, stateDir string) string {
	t.Helper()
	binDir := filepath.Join(t.TempDir(), "shims")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "users"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "groups"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "groups", "kvm"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	writeShim := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	qState := client.SingleQuotePOSIX(stateDir)
	writeShim("id", `if [ "${1:-}" = "-u" ] && [ -n "${2:-}" ]; then
  [ -f `+qState+`/users/"$2" ] || exit 1
  echo 999
  exit 0
fi
exec /usr/bin/id "$@"`)
	writeShim("getent", `if [ "${1:-}" = "group" ] && [ -n "${2:-}" ]; then
  [ -f `+qState+`/groups/"$2" ] || exit 2
  echo "$2:x:999:"
  exit 0
fi
exec /usr/bin/getent "$@"`)
	writeShim("useradd", `for a in "$@"; do acct="$a"; done
printf '%s\n' "$*" > `+qState+`/users/"$acct"
printf '' > `+qState+`/groups/"$acct"
printf 'useradd %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("usermod", `printf 'usermod %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("userdel", `rm -f `+qState+`/users/"$1"
printf 'userdel %s\n' "$1" >> `+qState+`/ops.log`)
	writeShim("groupdel", `rm -f `+qState+`/groups/"$1"
printf 'groupdel %s\n' "$1" >> `+qState+`/ops.log`)
	writeShim("setfacl", `printf 'setfacl %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("udevadm", `printf 'udevadm %s\n' "$*" >> `+qState+`/ops.log`)
	return binDir
}

func rewriteSlotsScriptForRoot(root, sc string) string {
	sc = rewriteLauncherScriptForRoot(root, sc)
	sc = strings.ReplaceAll(sc, "/dev/nitro_enclaves", filepath.Join(root, "dev", "nitro_enclaves"))
	sc = strings.ReplaceAll(sc, "/etc/udev/rules.d", filepath.Join(root, "etc", "udev", "rules.d"))
	return sc
}

func TestSlotsRootStepApplyNitroAndMultiUserUndo(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX slots root script execution test runs on Linux")
	}
	payload := []byte("#!/bin/sh\necho launcher-v1\n")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	staged := filepath.Join(t.TempDir(), "launch.bin")
	if err := os.WriteFile(staged, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	// Create a fake /dev/nitro_enclaves and pre-existing udev rule for user alice.
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dev", "nitro_enclaves"), []byte{}, 0o660); err != nil {
		t.Fatal(err)
	}
	udevDir := filepath.Join(root, "etc", "udev", "rules.d")
	if err := os.MkdirAll(udevDir, 0o755); err != nil {
		t.Fatal(err)
	}
	udevFile := filepath.Join(udevDir, "50-"+brand.Name+"-nitro.rules")
	userNitroRule := `KERNEL=="nitro_enclaves", RUN+="/usr/bin/setfacl -m u:alice:rw ` + filepath.Join(root, "dev", "nitro_enclaves") + `"`
	if err := os.WriteFile(udevFile, []byte(userNitroRule+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	shimState := t.TempDir()
	shims := makeFakeSlotAccountShims(t, shimState)
	env := append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"))

	makeScripts := func(user string) (string, string) {
		slotsStep, err := client.SlotsRootStep(user)
		if err != nil {
			t.Fatal(err)
		}
		launchStep, err := client.LauncherRootStep(user, staged, shaHex)
		if err != nil {
			t.Fatal(err)
		}
		apply, undo, _, err := client.BuildRootScript(user, []client.RootStepItem{slotsStep, launchStep})
		if err != nil {
			t.Fatal(err)
		}
		return apply, undo
	}
	aliceApply, aliceUndo := makeScripts("alice")
	bobApply, bobUndo := makeScripts("bob")

	runSh := func(label, sc string) {
		t.Helper()
		cmd := exec.Command("sh")
		cmd.Env = env
		cmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, sc))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s failed: %v\n%s", label, err, out)
		}
	}
	runSh("alice apply", aliceApply)
	runSh("bob apply", bobApply)

	// Verify all 16 slot accounts and Nitro udev entries exist.
	for i := range launch.SlotCount {
		acct := launch.SlotAccountName(i)
		raw, err := os.ReadFile(filepath.Join(shimState, "users", acct))
		if err != nil {
			t.Fatalf("missing slot account %s: %v", acct, err)
		}
		if !strings.Contains(string(raw), "--system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin") {
			t.Fatalf("useradd flags for %s = %q", acct, string(raw))
		}
	}
	udevAfterApply, err := os.ReadFile(udevFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(udevAfterApply), launch.SlotAccountName(0)+":rw") || !strings.Contains(string(udevAfterApply), launch.SlotAccountName(15)+":rw") {
		t.Fatalf("udev rules missing slot entries:\n%s", string(udevAfterApply))
	}

	// Alice undoes: Bob still has a sudoers file so slot accounts, store,
	// launcher binary and Nitro slot rules MUST remain intact.
	runSh("alice undo", aliceUndo)
	if _, err := os.Stat(filepath.Join(root, "etc", "sudoers.d", brand.Name+"-alice")); !os.IsNotExist(err) {
		t.Fatalf("alice sudoers survived alice undo")
	}
	if _, err := os.Stat(filepath.Join(root, "var", "lib", brand.Name, "store", "sha256")); err != nil {
		t.Fatalf("alice undo removed shared store while bob still active: %v", err)
	}
	if _, err := os.Stat(filepath.Join(shimState, "users", launch.SlotAccountName(0))); err != nil {
		t.Fatalf("alice undo removed slot accounts while bob still active: %v", err)
	}

	// Bob undoes: last user gone -> sudoers removed first, then launcher,
	// Nitro slot lines (preserving alice's user line!), all 16 accounts, and store dirs.
	runSh("bob undo", bobUndo)
	for _, gone := range []string{
		filepath.Join(root, "etc", "sudoers.d", brand.Name+"-bob"),
		filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch"),
		filepath.Join(root, "var", "lib", brand.Name, "store"),
		filepath.Join(root, "var", "lib", brand.Name, "slots"),
		filepath.Join(root, "var", "lib", brand.Name, "sessions"),
		filepath.Join(root, "var", "lib", brand.Name, "vms"),
		filepath.Join(shimState, "users", launch.SlotAccountName(0)),
		filepath.Join(shimState, "users", launch.SlotAccountName(15)),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("bob undo left %s behind (err=%v)", gone, err)
		}
	}
	udevAfterUndo, err := os.ReadFile(udevFile)
	if err != nil {
		t.Fatalf("bob undo deleted non-slot user Nitro udev rule: %v", err)
	}
	if !strings.Contains(string(udevAfterUndo), "u:alice:rw") || strings.Contains(string(udevAfterUndo), launch.SlotAccountName(0)) {
		t.Fatalf("unexpected udev rules after undo:\n%s", string(udevAfterUndo))
	}

	// Symlink at /var/lib/<brand>/store must be refused.
	symRoot := t.TempDir()
	elsewhere := filepath.Join(symRoot, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(symRoot, "var", "lib", brand.Name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(symRoot, "var", "lib", brand.Name, "store")); err != nil {
		t.Fatal(err)
	}
	cmdSym := exec.Command("sh")
	cmdSym.Env = env
	cmdSym.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(symRoot, aliceApply))
	if err := cmdSym.Run(); err == nil {
		t.Fatal("symlinked /var/lib/<brand>/store succeeded, want failure")
	}
}

func TestSlotsRootStepUndoPropagatesUserdelAndGroupdelFailures(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX slots undo failure test runs on Linux")
	}
	for _, tc := range []struct {
		name      string
		failCmd   string
		failMatch string
	}{
		{name: "userdel-busy", failCmd: "userdel", failMatch: launch.SlotAccountName(0)},
		{name: "groupdel-busy", failCmd: "groupdel", failMatch: launch.SlotAccountName(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			shimState := t.TempDir()
			shims := makeFakeSlotAccountShims(t, shimState)

			// Inject a failure flag file into the target shim so the first undo
			// fails and a retry succeeds after clearing the flag.
			failFlag := filepath.Join(shimState, "fail-"+tc.failCmd)
			if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			shimPath := filepath.Join(shims, tc.failCmd)
			origShim, err := os.ReadFile(shimPath)
			if err != nil {
				t.Fatal(err)
			}
			injected := "#!/bin/sh\nset -eu\nif [ -f " + client.SingleQuotePOSIX(failFlag) + " ] && [ \"${1:-}\" = " + client.SingleQuotePOSIX(tc.failMatch) + " ]; then echo '" + tc.failCmd + ": busy' >&2; exit 8; fi\n" + strings.TrimPrefix(string(origShim), "#!/bin/sh\nset -eu\n")
			if err := os.WriteFile(shimPath, []byte(injected), 0o755); err != nil {
				t.Fatal(err)
			}

			env := append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"))
			slotsStep, err := client.SlotsRootStep("alice")
			if err != nil {
				t.Fatal(err)
			}
			applyScript, undoScript, _, err := client.BuildRootScript("alice", []client.RootStepItem{slotsStep})
			if err != nil {
				t.Fatal(err)
			}

			applyCmd := exec.Command("sh")
			applyCmd.Env = env
			applyCmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, applyScript))
			if out, err := applyCmd.CombinedOutput(); err != nil {
				t.Fatalf("apply failed: %v\n%s", err, out)
			}

			// Undo must fail, keep runtime directories, and keep the undo record.
			undoCmd := exec.Command("sh")
			undoCmd.Env = env
			undoCmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, undoScript))
			out, err := undoCmd.CombinedOutput()
			if err == nil {
				t.Fatalf("undo succeeded despite %s failure; output:\n%s", tc.failCmd, out)
			}
			if !strings.Contains(string(out), tc.failCmd+": busy") {
				t.Errorf("undo suppressed %s stderr; got:\n%s", tc.failCmd, out)
			}
			for _, kept := range []string{
				filepath.Join(root, "var", "lib", brand.Name, "store"),
				filepath.Join(root, "var", "lib", brand.Name, "slots"),
				filepath.Join(root, "var", "lib", brand.Name, "sessions"),
				filepath.Join(root, "var", "lib", brand.Name, "vms"),
				filepath.Join(root, "var", "lib", brand.Name, "root-steps", "alice", "undo.sh"),
				filepath.Join(root, "var", "lib", brand.Name, "root-steps", "alice", "applied.json"),
			} {
				if _, statErr := os.Stat(kept); statErr != nil {
					t.Errorf("failed undo removed %s prematurely: %v", kept, statErr)
				}
			}

			// Clear failure and retry undo: now everything must clean up.
			if err := os.Remove(failFlag); err != nil {
				t.Fatal(err)
			}
			retryCmd := exec.Command("sh")
			retryCmd.Env = env
			retryCmd.Stdin = strings.NewReader(rewriteSlotsScriptForRoot(root, undoScript))
			if out, err := retryCmd.CombinedOutput(); err != nil {
				t.Fatalf("retry undo failed: %v\n%s", err, out)
			}
			for _, gone := range []string{
				filepath.Join(root, "var", "lib", brand.Name, "store"),
				filepath.Join(root, "var", "lib", brand.Name, "root-steps", "alice", "undo.sh"),
				filepath.Join(root, "var", "lib", brand.Name, "root-steps", "alice", "applied.json"),
			} {
				if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
					t.Errorf("retry undo left %s behind (err=%v)", gone, statErr)
				}
			}
		})
	}
}

func TestSlotsAndLauncherTransactionLockGrepErrorAndSignalCleanup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX slots/launcher transaction lock test runs on Linux")
	}
	payload := []byte("#!/bin/sh\necho launcher-v1\n")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	staged := filepath.Join(t.TempDir(), "launch.bin")
	if err := os.WriteFile(staged, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("slots_and_launcher_undo_blocks_concurrent_apply_under_one_lock", func(t *testing.T) {
		root := t.TempDir()
		shimState := t.TempDir()
		shims := makeFakeSlotAccountShims(t, shimState)

		inUndo := filepath.Join(shimState, "in_slots_undo")
		releaseUndo := filepath.Join(shimState, "release_undo")
		origUserdel, err := os.ReadFile(filepath.Join(shims, "userdel"))
		if err != nil {
			t.Fatal(err)
		}
		pausedUserdel := "#!/bin/sh\nset -eu\n" +
			"if [ ! -f " + client.SingleQuotePOSIX(inUndo) + " ]; then : > " + client.SingleQuotePOSIX(inUndo) + "; while [ ! -f " + client.SingleQuotePOSIX(releaseUndo) + " ]; do sleep 0.02; done; fi\n" +
			strings.TrimPrefix(string(origUserdel), "#!/bin/sh\nset -eu\n")
		if err := os.WriteFile(filepath.Join(shims, "userdel"), []byte(pausedUserdel), 0o755); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"))

		makeScripts := func(user string) (string, string) {
			sl, err := client.SlotsRootStep(user)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := client.LauncherRootStep(user, staged, shaHex)
			if err != nil {
				t.Fatal(err)
			}
			a, u, _, err := client.BuildRootScript(user, []client.RootStepItem{sl, ln})
			if err != nil {
				t.Fatal(err)
			}
			return rewriteSlotsScriptForRoot(root, a), rewriteSlotsScriptForRoot(root, u)
		}
		aliceApply, aliceUndo := makeScripts("alice")
		bobApply, _ := makeScripts("bob")

		runSh := func(sc string) ([]byte, error) {
			c := exec.Command("sh")
			c.Env = env
			c.Stdin = strings.NewReader(sc)
			return c.CombinedOutput()
		}
		if out, err := runSh(aliceApply); err != nil {
			t.Fatalf("alice apply: %v\n%s", err, out)
		}

		undoDone := make(chan error, 1)
		go func() {
			_, err := runSh(aliceUndo)
			undoDone <- err
		}()
		for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
			if _, err := os.Stat(inUndo); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := os.Stat(inUndo); err != nil {
			t.Fatal("alice undo did not reach userdel")
		}

		// Start Bob's apply concurrently; it must wait for Alice's undo transaction
		// to release launcher.lock rather than racing between undo launcher and undo slots.
		bobDone := make(chan error, 1)
		go func() {
			_, err := runSh(bobApply)
			bobDone <- err
		}()
		select {
		case err := <-bobDone:
			t.Fatalf("bob apply finished while alice undo still held launcher.lock (err=%v)", err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := os.WriteFile(releaseUndo, []byte("go"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := <-undoDone; err != nil {
			t.Fatalf("alice undo failed: %v", err)
		}
		if err := <-bobDone; err != nil {
			t.Fatalf("bob apply failed after lock release: %v", err)
		}
		// Bob's sudoers, shared launcher, store and slot accounts must all be intact.
		for _, want := range []string{
			filepath.Join(root, "etc", "sudoers.d", brand.Name+"-bob"),
			filepath.Join(root, "usr", "local", "libexec", brand.Name, "launch"),
			filepath.Join(root, "var", "lib", brand.Name, "store", "sha256"),
			filepath.Join(shimState, "users", launch.SlotAccountName(0)),
		} {
			if _, err := os.Stat(want); err != nil {
				t.Errorf("concurrent undo/apply left Bob missing %s: %v", want, err)
			}
		}
	})

	t.Run("grep_exit_2_does_not_wipe_shared_nitro_udev_rules", func(t *testing.T) {
		root := t.TempDir()
		udevDir := filepath.Join(root, "etc", "udev", "rules.d")
		if err := os.MkdirAll(udevDir, 0o755); err != nil {
			t.Fatal(err)
		}
		udevFile := filepath.Join(udevDir, "50-"+brand.Name+"-nitro.rules")
		origContent := "KERNEL==\"nitro_enclaves\", RUN+=\"/usr/bin/setfacl -m u:bob:rw /dev/nitro_enclaves\"\n"
		if err := os.WriteFile(udevFile, []byte(origContent), 0o644); err != nil {
			t.Fatal(err)
		}

		shimDir := filepath.Join(t.TempDir(), "grep-fail")
		if err := os.MkdirAll(shimDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Fail grep with exit 2 (I/O error) when reading the rules file.
		if err := os.WriteFile(filepath.Join(shimDir, "grep"), []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		p := api.CapProbe{
			OS: "linux", Arch: "arm64", Kernel: "6.18.0", User: "alice",
			HasSetfacl: true, Nitro: &api.Nitro{Present: true, Usable: false},
			Walls: []api.WallProbe{{Driver: "nitro", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"nitro_present": "true", "nitro_usable": "false"}}},
		}
		plan := client.PlanRootSteps(p, api.RuntimeStatus{})
		env := append(os.Environ(), "PATH="+shimDir+":"+os.Getenv("PATH"))
		for _, tc := range []struct {
			name string
			sc   string
		}{
			{name: "nitro_udev_apply", sc: rewriteSlotsScriptForRoot(root, plan.Script)},
			{name: "nitro_udev_undo", sc: rewriteSlotsScriptForRoot(root, plan.UndoScript)},
		} {
			cmd := exec.Command("sh")
			cmd.Env = env
			cmd.Stdin = strings.NewReader(tc.sc)
			if err := cmd.Run(); err == nil {
				t.Errorf("%s succeeded despite grep exit 2", tc.name)
			}
			got, err := os.ReadFile(udevFile)
			if err != nil || string(got) != origContent {
				t.Fatalf("%s modified or deleted shared udev rules after grep exit 2: got=(%q, %v)", tc.name, string(got), err)
			}
		}
	})

	t.Run("sigterm_cleans_up_mkdir_fallback_lock_dir", func(t *testing.T) {
		root := t.TempDir()
		shimState := t.TempDir()
		shims := makeFakeSlotAccountShims(t, shimState)
		// Hide flock via a minimal PATH containing standard utils minus flock,
		// and pause inside useradd so we can deliver SIGTERM mid-lock.
		noFlockBin := filepath.Join(t.TempDir(), "noflock")
		if err := os.MkdirAll(noFlockBin, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"sh", "install", "mkdir", "rmdir", "rm", "sleep", "mktemp", "chmod", "mv", "printf", "cat", "dirname"} {
			if p, err := exec.LookPath(tool); err == nil {
				_ = os.Symlink(p, filepath.Join(noFlockBin, tool))
			}
		}
		lockedMarker := filepath.Join(shimState, "locked")
		if err := os.WriteFile(filepath.Join(shims, "useradd"), []byte("#!/bin/sh\n: > "+client.SingleQuotePOSIX(lockedMarker)+"\nsleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		sl, err := client.SlotsRootStep("alice")
		if err != nil {
			t.Fatal(err)
		}
		sc := rewriteSlotsScriptForRoot(root, sl.Command)
		cmd := exec.Command("sh", "-c", sc)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Env = []string{"PATH=" + shims + ":" + noFlockBin}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
			if _, err := os.Stat(lockedMarker); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := os.Stat(lockedMarker); err != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			t.Fatal("slots script did not acquire mkdir fallback lock")
		}
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		_ = cmd.Wait()
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		lockDir := filepath.Join(root, "var", "lib", brand.Name, "launcher.lock.d")
		if _, err := os.Stat(lockDir); !os.IsNotExist(err) {
			t.Fatalf("SIGTERM leaked mkdir fallback lock dir %s (err=%v)", lockDir, err)
		}
	})
}
