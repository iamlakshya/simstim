package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
)

func newIsolatedTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	return NewStore(Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
}

func TestWritePinFileRefusesConflictingExistingPin(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	k1 := genEd25519Signer(t).PublicKey()
	k2 := genEd25519Signer(t).PublicKey()
	fp1 := ssh.FingerprintSHA256(k1)
	fp2 := ssh.FingerprintSHA256(k2)

	if _, _, err := createPinFile(ctx, "box", []ssh.PublicKey{k1}, ""); err != nil {
		t.Fatalf("initial createPinFile: %v", err)
	}
	// Conflicting first-use pin must be refused under the lock without overwriting.
	_, _, err := createPinFile(ctx, "box", []ssh.PublicKey{k2}, "")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "host_key_mismatch" || ue.Kind != KindRefused {
		t.Fatalf("conflicting createPinFile = %v, want host_key_mismatch KindRefused", err)
	}
	got, err := st.PinnedFingerprints("box")
	if err != nil || len(got) != 1 || got[0] != fp1 {
		t.Fatalf("pin after conflicting write = %v (%v), want [%s]", got, err, fp1)
	}

	// Identical key reports created=false without overwriting.
	fps, created, err := createPinFile(ctx, "box", []ssh.PublicKey{k1}, "")
	if err != nil || created || len(fps) != 1 || fps[0] != fp1 {
		t.Fatalf("identical createPinFile = (%v, %v, %v), want ([%s], false, nil)", fps, created, err, fp1)
	}

	// Explicit replacePinFile (ApplyRekey) replaces the pin cleanly.
	if err := replacePinFile(ctx, "box", []ssh.PublicKey{k2}); err != nil {
		t.Fatalf("replacePinFile: %v", err)
	}
	got, err = st.PinnedFingerprints("box")
	if err != nil || len(got) != 1 || got[0] != fp2 {
		t.Fatalf("pin after replacePinFile = %v (%v), want [%s]", got, err, fp2)
	}
}

func TestRemovePinFailsWhenLockOrPathFails(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	k1 := genEd25519Signer(t).PublicKey()
	if _, _, err := createPinFile(ctx, "box", []ssh.PublicKey{k1}, ""); err != nil {
		t.Fatalf("createPinFile: %v", err)
	}
	p, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	// Replace the lock file with a directory so lockPathContext fails.
	_ = os.Remove(p + ".lock")
	if err := os.MkdirAll(p+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := st.RemovePin(ctx, "box"); err == nil {
		t.Fatal("RemovePin succeeded despite lock acquisition failure")
	}
	if !st.HasPin("box") {
		t.Fatal("RemovePin deleted pin file after lock acquisition failed")
	}

	// Invalid host name must return an error, not nil.
	if err := st.RemovePin(ctx, "../bad"); err == nil {
		t.Fatal("RemovePin succeeded for invalid host name")
	}
}

func TestApplyRekeyPropagatesHostReadErrorAndScopesToStore(t *testing.T) {
	// Populate process-default Store with a different trusted host so any
	// default-store bypass is immediately detected.
	sshDirs(t)
	defaultCtx := context.Background()
	if err := SaveHost(defaultCtx, Host{Name: "box", SSH: "default.invalid", Trusted: true}); err != nil {
		t.Fatal(err)
	}

	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	k1 := genEd25519Signer(t).PublicKey()
	k2 := genEd25519Signer(t).PublicKey()
	fp1 := ssh.FingerprintSHA256(k1)
	if _, _, err := createPinFile(ctx, "box", []ssh.PublicKey{k1}, ""); err != nil {
		t.Fatal(err)
	}

	// Corrupt hosts.toml in explicit Store: ApplyRekey must fail before replacing pin.
	hostsPath := filepath.Join(st.ConfigDir(), "hosts.toml")
	if err := os.MkdirAll(filepath.Dir(hostsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, []byte("[[hosts\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyRekey(ctx, Host{Name: "box", SSH: "isolated.invalid"}, []ssh.PublicKey{k2}); err == nil {
		t.Fatal("ApplyRekey succeeded with corrupt hosts.toml")
	}
	got, err := st.PinnedFingerprints("box")
	if err != nil || len(got) != 1 || got[0] != fp1 {
		t.Fatalf("pin changed despite corrupt hosts.toml: %v (%v)", got, err)
	}

	// Valid trusted host in explicit Store: ApplyRekey resets Trusted only in explicit Store.
	_ = os.Remove(hostsPath)
	if err := st.SaveHost(ctx, Host{Name: "box", SSH: "isolated.invalid", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyRekey(ctx, Host{Name: "box", SSH: "isolated.invalid"}, []ssh.PublicKey{k2}); err != nil {
		t.Fatalf("ApplyRekey: %v", err)
	}
	afterIsolated, err := st.FindHost("box")
	if err != nil || afterIsolated.Trusted {
		t.Fatalf("explicit store host Trusted = %v (err=%v), want false", afterIsolated.Trusted, err)
	}
	afterDefault, err := FindHost("box")
	if err != nil || !afterDefault.Trusted {
		t.Fatalf("default store host was mutated by isolated ApplyRekey: Trusted=%v err=%v", afterDefault.Trusted, err)
	}
}

func TestCheckUserTrustRefusesUntrustedSetEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ssh probe test requires Unix OpenSSH")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	cfg := "Host box\n  HostName 127.0.0.1\n  Port 1\n  SetEnv LEAKED=secret\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := checkUserTrust(ctx, Host{Name: "box", SSH: "box", SSHConfig: cfgPath, Trusted: false})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("checkUserTrust with SetEnv = %v, want grant_refused KindRefused", err)
	}
}

func TestCheckRevokedFailsOnSSHSpawnError(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	t.Setenv("PATH", t.TempDir())
	err := checkRevoked(ctx, Host{Name: "box", SSH: "box"}, "")
	if err == nil {
		t.Fatal("checkRevoked silently passed when ssh binary could not be executed")
	}
}

func TestPinHintsFollowSingleSentenceAndQuotingRules(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	k1 := genEd25519Signer(t).PublicKey()
	k2 := genEd25519Signer(t).PublicKey()
	fp2 := ssh.FingerprintSHA256(k2)
	if _, _, err := createPinFile(ctx, "box", []ssh.PublicKey{k1}, ""); err != nil {
		t.Fatal(err)
	}

	_, err := PinHostKey(ctx, Host{Name: "box", SSH: "box"}, PinOptions{HostKey: fp2})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "host_key_mismatch" {
		t.Fatalf("PinHostKey mismatch = %v, want host_key_mismatch", err)
	}
	wantCmd := fmt.Sprintf("%s host rekey box --host-key %s", brand.Name, ShellWord(fp2))
	if ue.Hint != wantCmd {
		t.Errorf("mismatch hint = %q, want %q", ue.Hint, wantCmd)
	}

	ke := st.hostKeyChangedError(Host{Name: "box", SSH: "box"}, "REMOTE HOST IDENTIFICATION HAS CHANGED\n"+fp2+"\n")
	if ke == nil {
		t.Fatal("expected hostKeyChangedError")
	}
	if strings.Count(ke.Hint, ". ") > 0 || !strings.HasSuffix(ke.Hint, ".") {
		t.Errorf("hostKeyChangedError hint must be one sentence ending with a full stop: %q", ke.Hint)
	}
	if !strings.Contains(ke.Hint, brand.Name+" host rekey box") {
		t.Errorf("hostKeyChangedError hint missing rekey command: %q", ke.Hint)
	}
}
