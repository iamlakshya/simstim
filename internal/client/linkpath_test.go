package client

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestResolveLinkPathUsesContextualStore(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	// Point DefaultStore at a separate temp tree so any bypass shows up.
	defHome := t.TempDir()
	t.Setenv("HOME", defHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(defHome, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(defHome, ".state"))

	stHome := t.TempDir()
	st := NewStore(Roots{
		HomeDir:   stHome,
		ConfigDir: filepath.Join(stHome, "cfg"),
		StateDir:  filepath.Join(stHome, "state"),
	})
	sshCfg := filepath.Join(stHome, "custom_ssh_config")
	if err := os.WriteFile(sshCfg, []byte("Host jumpbox\n  Hostname 203.0.113.7\n  ProxyJump bastion.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := Host{Name: "jumpbox", SSH: "jumpbox", SSHConfig: "~/custom_ssh_config"}

	lp := ResolveLinkPath(WithStore(t.Context(), st), h)
	if lp.Kind != RouteJump || !slices.Equal(lp.ProxyJump, []string{"bastion.example"}) {
		t.Fatalf("ResolveLinkPath = %+v, want jump via [bastion.example]", lp)
	}
	if _, err := os.Stat(st.WrapperConfigPath(h)); err != nil {
		t.Fatalf("contextual store wrapper missing: %v", err)
	}
	if _, err := os.Stat(DefaultStore().WrapperConfigPath(h)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("DefaultStore wrapper was created (Store bypassed): %v", err)
	}
}

func TestRunBoundedOutputDropsUnusedStderrAndDefaultsWaitDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh helper")
	}
	cmd := exec.Command("/bin/sh", "-c", "printf out; printf err >&2")
	out, err := runBoundedOutput(cmd, 64)
	if err != nil {
		t.Fatalf("runBoundedOutput: %v", err)
	}
	if string(out) != "out" {
		t.Fatalf("stdout = %q, want out", string(out))
	}
	if cmd.Stderr != nil {
		t.Fatalf("runBoundedOutput assigned cmd.Stderr = %T, want nil", cmd.Stderr)
	}
	if cmd.WaitDelay != 2*time.Second {
		t.Fatalf("runBoundedOutput WaitDelay = %v, want 2s", cmd.WaitDelay)
	}

	comb := exec.Command("/bin/sh", "-c", "printf out; printf err >&2")
	got, err := runBoundedCombinedOutput(comb, 64)
	if err != nil {
		t.Fatalf("runBoundedCombinedOutput: %v", err)
	}
	if string(got) != "outerr" && string(got) != "errout" {
		t.Fatalf("combined = %q, want out+err", string(got))
	}
	if comb.WaitDelay != 2*time.Second {
		t.Fatalf("runBoundedCombinedOutput WaitDelay = %v, want 2s", comb.WaitDelay)
	}
}
