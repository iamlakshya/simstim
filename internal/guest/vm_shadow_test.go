package guest

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestConfigureGuestShadowAndGShadow(t *testing.T) {
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "group"), []byte("root:x:0:\ntty:x:5:\ndocker:x:988:existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "shadow"), []byte("root:*:19000:0:99999:7:::\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "gshadow"), []byte("root:*::\ndocker:!::existing\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	// Run twice to confirm idempotency (no duplicate entries on --keep-system).
	for i := range 2 {
		if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true, Docker: true}); err != nil {
			t.Fatalf("configureGuestEtc run %d: %v", i+1, err)
		}
	}

	shadowBytes, err := os.ReadFile(filepath.Join(etc, "shadow"))
	if err != nil {
		t.Fatalf("read /etc/shadow: %v", err)
	}
	shadow := string(shadowBytes)
	for _, want := range []string{
		"root:*:19000:0:99999:7:::\n",
		"holder:*:20000:0:99999:7:::\n",
		"agent:*:20000:0:99999:7:::\n",
	} {
		if got := strings.Count(shadow, want); got != 1 {
			t.Errorf("/etc/shadow count of %q = %d, want 1:\n%s", want, got, shadow)
		}
	}
	if fi, err := os.Stat(filepath.Join(etc, "shadow")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("/etc/shadow mode = %v (err=%v), want 0640", fi, err)
	}

	gshadowBytes, err := os.ReadFile(filepath.Join(etc, "gshadow"))
	if err != nil {
		t.Fatalf("read /etc/gshadow: %v", err)
	}
	gshadow := string(gshadowBytes)
	for _, want := range []string{
		"holder:!::\n",
		"agent:!::\n",
		"docker:!::existing,agent\n",
	} {
		if got := strings.Count(gshadow, want); got != 1 {
			t.Errorf("/etc/gshadow count of %q = %d, want 1:\n%s", want, got, gshadow)
		}
	}
	if fi, err := os.Stat(filepath.Join(etc, "gshadow")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("/etc/gshadow mode = %v (err=%v), want 0640", fi, err)
	}
}

func TestConfigureGuestShadowModeZeroAndReadError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode 0000 test is Unix-only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "shadow")
	if err := os.WriteFile(path, []byte("root:*:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if err := writePreservingMode(path, []byte("root:*:19000:0:99999:7:::\nagent:*:20000:0:99999:7:::\n"), 0o000); err != nil {
		t.Fatalf("writePreservingMode(0000): %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o000 {
		t.Fatalf("mode = %v (err=%v), want 0000", fi, err)
	}
	if os.Geteuid() != 0 {
		// Unreadable /etc/shadow must return an error rather than wiping existing entries.
		if err := configureGuestShadow(dir, true, false); err == nil {
			t.Fatal("configureGuestShadow succeeded on unreadable mode-0000 /etc/shadow")
		}
		_ = os.Chmod(path, 0o600)
		got, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(got), "root:*:19000") {
			t.Fatalf("unreadable /etc/shadow was altered: %q (err=%v)", got, err)
		}
	}
}

func TestConfigureGuestShadowCreatesShadowWhenSudoAndSkipsAbsentGShadow(t *testing.T) {
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
		t.Fatalf("configureGuestEtc: %v", err)
	}
	shadowBytes, err := os.ReadFile(filepath.Join(etc, "shadow"))
	if err != nil {
		t.Fatalf("expected /etc/shadow to be created when sudo=true: %v", err)
	}
	if !strings.Contains(string(shadowBytes), "agent:*:20000:0:99999:7:::\n") {
		t.Errorf("/etc/shadow missing agent entry:\n%s", shadowBytes)
	}
	if fi, err := os.Stat(filepath.Join(etc, "shadow")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("new /etc/shadow mode = %v (err=%v), want 0600", fi, err)
	}
	if _, err := os.Stat(filepath.Join(etc, "gshadow")); !os.IsNotExist(err) {
		t.Errorf("expected absent /etc/gshadow not to be created, err=%v", err)
	}
}

func TestConfigureGuestSudoShimLifecycle(t *testing.T) {
	root := t.TempDir()
	shimPath := filepath.Join(root, "usr", "local", "bin", "sudo")

	// When sudo=true and no sudo binary exists, shim is created and executable.
	if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
		t.Fatalf("configureGuestEtc(sudo, missing binary): %v", err)
	}
	fi, err := os.Stat(shimPath)
	if err != nil {
		t.Fatalf("expected sudo hint shim at %s: %v", shimPath, err)
	}
	if runtime.GOOS != "windows" {
		if fi.Mode().Perm() != 0o755 {
			t.Errorf("shim mode = %o, want 0755", fi.Mode().Perm())
		}
		// Re-writing over a non-executable shim restores mode 0755 (--keep-system).
		if err := os.Chmod(shimPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
			t.Fatalf("re-run configureGuestEtc: %v", err)
		}
		if fi2, err := os.Stat(shimPath); err != nil || fi2.Mode().Perm() != 0o755 {
			t.Errorf("shim mode after re-run = %v (err=%v), want 0755", fi2, err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, "sh", "-n", shimPath).CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("sh -n sudo shim failed: %v\n%s", err, out)
		}

		// Execute a sandboxed copy of the shim with paths pointing inside root:
		// 1) with no real sudo binary -> exits 127 with plain Try: hint on stderr;
		// 2) with a real executable sudo binary -> delegates arguments and exit code.
		raw, err := os.ReadFile(shimPath)
		if err != nil {
			t.Fatal(err)
		}
		testShim := filepath.Join(root, "run-shim.sh")
		rewritten := strings.NewReplacer(
			"/usr/bin/sudo", filepath.Join(root, "usr/bin/sudo"),
			"/bin/sudo", filepath.Join(root, "bin/sudo"),
			"/usr/sbin/sudo", filepath.Join(root, "usr/sbin/sudo"),
			"/sbin/sudo", filepath.Join(root, "sbin/sudo"),
			"/usr/local/sbin/sudo", filepath.Join(root, "usr/local/sbin/sudo"),
		).Replace(string(raw))
		if err := os.WriteFile(testShim, []byte(rewritten), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
		out1, err1 := exec.CommandContext(ctx1, testShim, "id").CombinedOutput()
		cancel1()
		var exitErr *exec.ExitError
		if !errors.As(err1, &exitErr) || exitErr.ExitCode() != 127 {
			t.Fatalf("shim without real sudo: err=%v out=%q, want exit 127", err1, out1)
		}
		if !strings.Contains(string(out1), "sudo is not installed") || !strings.Contains(string(out1), "Try:") || !strings.Contains(string(out1), "--image") {
			t.Errorf("shim stderr missing expected message/hint:\n%s", out1)
		}

		if err := os.MkdirAll(filepath.Join(root, "usr", "local", "sbin"), 0o755); err != nil {
			t.Fatal(err)
		}
		realSudo := filepath.Join(root, "usr", "local", "sbin", "sudo")
		if err := os.WriteFile(realSudo, []byte("#!/bin/sh\necho \"DELEGATED:$*\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		out2, err2 := exec.CommandContext(ctx2, testShim, "-n", "id").CombinedOutput()
		cancel2()
		if err2 != nil || strings.TrimSpace(string(out2)) != "DELEGATED:-n id" {
			t.Fatalf("shim delegation: err=%v out=%q, want DELEGATED:-n id", err2, out2)
		}
		_ = os.Remove(realSudo)
	}

	// Turning sudo off removes the shim.
	if _, err := configureGuestEtc(root, vmBootConfig{Sudo: false}); err != nil {
		t.Fatalf("configureGuestEtc(sudo=false): %v", err)
	}
	if _, err := os.Stat(shimPath); !os.IsNotExist(err) {
		t.Errorf("expected sudo shim removed when sudo=false, err=%v", err)
	}

	// A non-executable file at /usr/bin/sudo does NOT suppress the shim.
	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		nonExec := filepath.Join(root, "usr", "bin", "sudo")
		if err := os.WriteFile(nonExec, []byte("not executable"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
			t.Fatalf("configureGuestEtc(non-exec sudo): %v", err)
		}
		if _, err := os.Stat(shimPath); err != nil {
			t.Errorf("expected shim when /usr/bin/sudo is not executable: %v", err)
		}
		// Making /usr/bin/sudo executable removes the shim.
		if err := os.Chmod(nonExec, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
			t.Fatalf("configureGuestEtc(real executable sudo): %v", err)
		}
		if _, err := os.Stat(shimPath); !os.IsNotExist(err) {
			t.Errorf("expected no sudo shim when /usr/bin/sudo is executable, err=%v", err)
		}
		_ = os.Remove(nonExec)

		// A dangling symlink at /usr/local/bin/sudo is left untouched.
		danglingTarget := filepath.Join(root, "missing-target")
		if err := os.Symlink(danglingTarget, shimPath); err != nil {
			t.Fatal(err)
		}
		if _, err := configureGuestEtc(root, vmBootConfig{Sudo: true}); err != nil {
			t.Fatalf("configureGuestEtc(dangling symlink): %v", err)
		}
		if _, err := os.Stat(danglingTarget); !os.IsNotExist(err) {
			t.Errorf("configureGuestSudoShim wrote through dangling symlink!")
		}
	}
}
