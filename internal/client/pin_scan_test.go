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
	"golang.org/x/crypto/ssh/knownhosts"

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
	_, _, _, err := checkUserTrust(ctx, Host{Name: "box", SSH: "box", SSHConfig: cfgPath, Trusted: false})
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

func TestPinFromKnownHostsRefusesSubstitutedKeyAfterAuthFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real OpenSSH test requires POSIX ssh and ssh-keygen")
	}
	userSSH := realSSH(t)
	keyPath := writeClientKey(t, userSSH)

	ed1 := genEd25519Signer(t)
	ed2 := genEd25519Signer(t)
	fpEd1 := ssh.FingerprintSHA256(ed1.PublicKey())

	srv := newTestSSHServer(t, ed1)
	cfg := fmt.Sprintf(
		"Host testbox\n"+
			"  HostName 127.0.0.1\n"+
			"  Port %d\n"+
			"  User testuser\n"+
			"  IdentityFile %q\n"+
			"  IdentitiesOnly yes\n"+
			"  UserKnownHostsFile %s\n",
		srv.port, keyPath, filepath.Join(userSSH, "known_hosts"),
	)
	writeFile(t, filepath.Join(userSSH, "config"), cfg)
	khAddr := fmt.Sprintf("[127.0.0.1]:%d", srv.port)
	writeFile(t, filepath.Join(userSSH, "known_hosts"), knownhosts.Line([]string{khAddr}, ed1.PublicKey())+"\n")

	ctx := context.Background()
	h := Host{Name: "box", SSH: "testbox"}

	// Case 1: Strict verification trusts ed1, auth fails, second connection swaps to ed2 (MITM).
	// Must refuse without pinning ed2.
	srv.setRejectAuth(true, func() {
		srv.setSignersNext(ed2)
	})
	if res, err := PinHostKey(ctx, h, PinOptions{}); err == nil {
		t.Fatalf("PinHostKey pinned substituted key %+v instead of refusing MITM", res)
	} else {
		var ue *UserError
		if !errors.As(err, &ue) || ue.Kind != KindRefused || ue.Code != "host_key_mismatch" {
			t.Fatalf("MITM err = %+v, want KindRefused host_key_mismatch", err)
		}
	}
	if HasPin("box") {
		t.Fatal("pin file was written despite key substitution")
	}

	// Case 2: Strict verification trusts ed1, auth fails, key stays ed1 -> pins ed1 as PinFromKnownHosts.
	srv.setSigners(ed1)
	srv.setRejectAuth(true, nil)
	res, err := PinHostKey(ctx, h, PinOptions{})
	if err != nil {
		t.Fatalf("PinHostKey with matching key after auth failure: %v", err)
	}
	if res.Source != PinFromKnownHosts || res.Fingerprint != fpEd1 {
		t.Fatalf("PinHostKey result = %+v, want PinFromKnownHosts %s", res, fpEd1)
	}
}

func TestPinnedFingerprintsBoundedRegularFile(t *testing.T) {
	st := newIsolatedTestStore(t)
	p, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, (256<<10)+16)
	for i := range big {
		big[i] = '#'
	}
	if err := os.WriteFile(p, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PinnedFingerprints("box"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("PinnedFingerprints on oversized file = %v, want size-limit error", err)
	}
}

func TestFetchHostKeysHonoursCancel(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx, cancel := context.WithCancel(WithStore(context.Background(), st))
	cancel()
	_, err := fetchHostKeys(ctx, Host{Name: "box", SSH: "box"}, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("fetchHostKeys on cancelled ctx = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(st.WrapperConfigPath(Host{Name: "box", SSH: "box"})); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("fetchHostKeys wrote SSH wrapper on cancelled ctx: statErr=%v", statErr)
	}
}

func TestForwardErrorContextUsesScopedStore(t *testing.T) {
	sshDirs(t) // empty default store (no pin)
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	sig1 := genEd25519Signer(t)
	sig2 := genEd25519Signer(t)
	fp1 := ssh.FingerprintSHA256(sig1.PublicKey())
	fp2 := ssh.FingerprintSHA256(sig2.PublicKey())
	if _, _, err := createPinFile(ctx, "box", []ssh.PublicKey{sig1.PublicKey()}, ""); err != nil {
		t.Fatal(err)
	}
	exit255 := execCommand("sh", "-c", "exit 255").Run()
	stderr := "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
		"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
		"The fingerprint for the ED25519 key sent by the remote host is\n" +
		fp2 + ".\nHost key verification failed.\n"
	err := ForwardErrorContext(ctx, Host{Name: "box", SSH: "box"}, exit255, stderr)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindRefused || ue.Code != "host_key_changed" ||
		!strings.Contains(ue.Msg, fp1) || !strings.Contains(ue.Msg, fp2) {
		t.Fatalf("ForwardErrorContext = %+v, want host_key_changed naming %s and %s", err, fp1, fp2)
	}
}

func TestPinFromKnownHostsRefusesWhenVerifiedFPMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake ssh shell script requires Unix")
	}
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	binDir := t.TempDir()
	fakeSSH := filepath.Join(binDir, "ssh")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// Auth succeeds with no host-key output and no DEBUG1 verified fingerprint:
	// must refuse rather than running an unauthenticated scan.
	scriptOK := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"-G\" ] && exit 0; done\nexit 0\n"
	if err := os.WriteFile(fakeSSH, []byte(scriptOK), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := PinHostKey(ctx, Host{Name: "box", SSH: "box"}, PinOptions{})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindRefused || ue.Code != "host_key_mismatch" {
		t.Fatalf("PinHostKey on empty verified session = %+v, want KindRefused host_key_mismatch", err)
	}
	if st.HasPin("box") {
		t.Fatal("pin file written despite missing verified fingerprint on empty session")
	}

	// Auth fails with Permission denied and no DEBUG1 verified fingerprint:
	// must propagate the SSH error and write no pin.
	scriptDenied := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"-G\" ] && exit 0; done\necho 'Permission denied (publickey).' >&2\nexit 255\n"
	if err := os.WriteFile(fakeSSH, []byte(scriptDenied), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = PinHostKey(ctx, Host{Name: "box", SSH: "box"}, PinOptions{})
	if err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("PinHostKey on unverified Permission denied = %v, want Permission denied error", err)
	}
	if st.HasPin("box") {
		t.Fatal("pin file written despite missing verified fingerprint on Permission denied")
	}
}
