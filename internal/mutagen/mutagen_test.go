package mutagen

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPinnedReleaseVerificationAndExtraction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub binary for version check")
	}
	binName := filepath.Base(PinnedBinary())
	archive := buildTestTarGz(t, map[string][]byte{
		binName:          []byte("#!/bin/sh\necho " + PinnedVersion + "\n"),
		agentsBundleName: []byte("agents-bundle"),
	})
	sum := sha256.Sum256(archive)
	wantDigest := hex.EncodeToString(sum[:])

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	key := runtime.GOOS + "/" + runtime.GOARCH
	origSpec, hadOrig := pinnedArchives[key]
	origBaseURL := pinnedBaseURL
	pinnedArchives[key] = pinnedArchive{
		file:   "mutagen_test.tar.gz",
		sha256: wantDigest,
	}
	pinnedBaseURL = srv.URL
	t.Cleanup(func() {
		if hadOrig {
			pinnedArchives[key] = origSpec
		} else {
			delete(pinnedArchives, key)
		}
		pinnedBaseURL = origBaseURL
	})

	t.Setenv("XDG_DATA_HOME", t.TempDir())
	var stderr bytes.Buffer
	gotBin, err := EnsurePinned(context.Background(), &stderr)
	if err != nil {
		t.Fatalf("EnsurePinned first call: %v", err)
	}
	if hits != 1 {
		t.Fatalf("HTTP hits = %d, want 1", hits)
	}
	if _, err := os.Stat(gotBin); err != nil {
		t.Fatalf("extracted binary missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(gotBin), agentsBundleName)); err != nil {
		t.Fatalf("%s missing: %v", agentsBundleName, err)
	}

	// Second call reuses verified cache with zero HTTP downloads.
	gotBin2, err := EnsurePinned(context.Background(), &stderr)
	if err != nil {
		t.Fatalf("EnsurePinned second call: %v", err)
	}
	if gotBin2 != gotBin || hits != 1 {
		t.Fatalf("cached EnsurePinned = (%q, hits=%d), want (%q, 1)", gotBin2, hits, gotBin)
	}

	// Corrupted digest is refused and leaves nothing installed.
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	pinnedArchives[key] = pinnedArchive{
		file:   "mutagen_test.tar.gz",
		sha256: strings.Repeat("0", 64),
	}
	_, err = EnsurePinned(context.Background(), &stderr)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "mutagen_digest" {
		t.Fatalf("bad digest err = %#v, want mutagen_digest", err)
	}
}

func TestExtractArchiveRefusesTraversal(t *testing.T) {
	badTar := buildTestTarGz(t, map[string][]byte{
		"../escape": []byte("evil"),
	})
	tmpTar := filepath.Join(t.TempDir(), "bad.tar.gz")
	if err := os.WriteFile(tmpTar, badTar, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGz(context.Background(), tmpTar, t.TempDir()); err == nil {
		t.Fatal("expected traversal tar entry to be refused")
	}
}

func TestBuildSSHAndSCPWrapArgs(t *testing.T) {
	hostTarget := "abc12345.box." + brand.Name
	sshArgs := BuildSSHWrapArgs("/cfg/ssh", []string{"-oConnectTimeout=5", "-p", "22", hostTarget, ".mutagen/agents/0.18.1/mutagen-agent", "synchronizer"})
	wantSSH := []string{"-F", "/cfg/ssh", "-oConnectTimeout=5", "-p", "22", hostTarget, `cd "$HOME" && .mutagen/agents/0.18.1/mutagen-agent synchronizer`}
	if !reflect.DeepEqual(sshArgs, wantSSH) {
		t.Fatalf("BuildSSHWrapArgs = %q, want %q", sshArgs, wantSSH)
	}

	lookup := func(target string) string {
		if target == hostTarget {
			return "/Users/me"
		}
		return ""
	}
	scpArgs := BuildSCPWrapArgs("/cfg/ssh", lookup, []string{"-C", "/tmp/agent.bin", hostTarget + ":.mutagen-agent1234"})
	wantSCP := []string{"-F", "/cfg/ssh", "-s", "-C", "/tmp/agent.bin", hostTarget + ":/Users/me/.mutagen-agent1234"}
	if !reflect.DeepEqual(scpArgs, wantSCP) {
		t.Fatalf("BuildSCPWrapArgs = %q, want %q", scpArgs, wantSCP)
	}

	// Non-mutagen relative path or traversal is NOT rewritten.
	untouched := BuildSCPWrapArgs("/cfg/ssh", lookup, []string{"/tmp/f", hostTarget + ":.mutagen/../etc/passwd"})
	if untouched[len(untouched)-1] != hostTarget+":.mutagen/../etc/passwd" {
		t.Fatalf("unsafe relative path unexpectedly rewritten: %q", untouched)
	}

	// When a sibling known_hosts exists beside cfgPath, both wrappers pass it
	// explicitly via -o UserKnownHostsFile=... so OpenSSH finds it even when
	// $HOME differs from /etc/passwd.
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(cfgDir, "config")
	khFile := filepath.Join(cfgDir, "known_hosts")
	if err := os.WriteFile(cfgFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(khFile, []byte("*."+brand.Name+" ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshWithKH := BuildSSHWrapArgs(cfgFile, []string{hostTarget, "uname -sm"})
	if !reflect.DeepEqual(sshWithKH[:4], []string{"-F", cfgFile, "-o", "UserKnownHostsFile=" + khFile}) {
		t.Fatalf("BuildSSHWrapArgs with sibling known_hosts = %q", sshWithKH)
	}
	scpWithKH := BuildSCPWrapArgs(cfgFile, lookup, []string{"/tmp/a", hostTarget + ":.mutagen-agent1"})
	if !reflect.DeepEqual(scpWithKH[:5], []string{"-F", cfgFile, "-o", "UserKnownHostsFile=" + khFile, "-s"}) {
		t.Fatalf("BuildSCPWrapArgs with sibling known_hosts = %q", scpWithKH)
	}
}

func TestWarnOncePrintsOnlyOnce(t *testing.T) {
	stateDir := t.TempDir()
	var buf bytes.Buffer
	if !WarnOnce(stateDir, &buf) {
		t.Fatal("first WarnOnce = false, want true")
	}
	if !strings.Contains(buf.String(), SyncWarningText) {
		t.Fatalf("first warning output = %q", buf.String())
	}
	buf.Reset()
	if WarnOnce(stateDir, &buf) {
		t.Fatal("second WarnOnce = true, want false")
	}
	if buf.Len() != 0 {
		t.Fatalf("second warning wrote %q, want empty", buf.String())
	}
}

func TestDataDirRespectsUnixSocketLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("UNIX_PATH_MAX applies to POSIX")
	}
	longState := filepath.Join(t.TempDir(), strings.Repeat("deep-folder-name-", 6))
	d := DataDir(longState)
	sock := filepath.Join(d, "daemon", "daemon.sock")
	if len(sock) > maxDaemonSockBytes {
		t.Fatalf("socket path %q (%d bytes) exceeds limit %d", sock, len(sock), maxDaemonSockBytes)
	}
	testhome.Check(t, d)

	shortState := testhome.TempDir(t, "ms")
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got, want := DataDir(shortState), filepath.Join(shortState, "mutagen"); got != want {
		t.Fatalf("DataDir(shortState) = %q, want %q", got, want)
	}
	fallback := DataDir(longState)
	if filepath.Dir(fallback) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(fallback), brand.Name+"-m-") {
		t.Fatalf("DataDir(longState) without XDG_RUNTIME_DIR = %q, want fallback in %s", fallback, os.TempDir())
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Fatalf("DataDir must not create fallback dir on disk: %v", err)
	}
}

func TestStartAndStopForSessionLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + logPath + "'\nexit 0\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	stateDir := testhome.TempDir(t, "ms")
	if got, want := DataDir(stateDir), filepath.Join(stateDir, "mutagen"); got != want {
		t.Fatalf("DataDir(%q) = %q, want %q (must stay inside test state dir)", stateDir, got, want)
	}
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "abcd2345",
		SessionName:     "my-app",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/my-app",
		RemoteHome:      "/home/agent",
		Ignore:          []string{"/.env.local", "/certs/dev.pem"},
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if active := ListActive(stateDir); len(active) != 1 || active[0].SessionID != "abcd2345" {
		t.Fatalf("ListActive after Start = %+v", active)
	}

	// StopForSession stops it cleanly (as called by `stop` / `rm`).
	if err := StopForSession(context.Background(), stateDir, "box", "abcd2345"); err != nil {
		t.Fatalf("StopForSession: %v", err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after StopForSession = %+v, want empty", active)
	}
	// Handle.Stop afterwards is a safe idempotent no-op.
	if err := h.Stop(context.Background()); err != nil {
		t.Fatalf("second Handle.Stop: %v", err)
	}

	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	out := string(logged)
	for _, want := range []string{
		"daemon start",
		"sync create --name " + h.Name(),
		"--mode two-way-safe",
		"--symlink-mode ignore",
		"--ignore-vcs",
		"--ignore /.env.local",
		"--ignore /certs/dev.pem",
		"sync flush " + h.Name(),
		"sync terminate " + h.Name(),
		"daemon stop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("mock mutagen log missing %q:\n%s", want, out)
		}
	}
}

func TestWaitSSHExecReadyRetriesTransientFailure(t *testing.T) {
	orig := sshProbeFunc
	t.Cleanup(func() { sshProbeFunc = orig })

	calls := 0
	sshProbeFunc = func(_ context.Context, _, _ string) (string, string, error) {
		calls++
		if calls < 3 {
			return "", "", errors.New("exec request failed on channel 0")
		}
		return "/home/agent", "/work/app", nil
	}
	target := "abc.box." + brand.Name
	home, pwd, err := waitSSHExecReady(context.Background(), "/cfg", target)
	if err != nil || calls != 3 || home != "/home/agent" || pwd != "/work/app" {
		t.Fatalf("waitSSHExecReady = (%q, %q, %v) calls=%d", home, pwd, err, calls)
	}

	calls = 0
	sshProbeFunc = func(_ context.Context, _, _ string) (string, string, error) {
		calls++
		return "", "", errors.New("exec request failed on channel 0")
	}
	if _, _, err := waitSSHExecReady(context.Background(), "/cfg", target); err == nil || calls != maxSSHProbeAttempts {
		t.Fatalf("exhausted probe err=%v calls=%d, want err after %d calls", err, calls, maxSSHProbeAttempts)
	}
}

func TestSyncCreateRetriesOnlyTransientHandshakeError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}

	t.Run("retries handshake error and succeeds on third attempt", func(t *testing.T) {
		tmp := t.TempDir()
		countFile := filepath.Join(tmp, "create.count")
		mockBin := filepath.Join(tmp, "mock-mutagen")
		script := `#!/bin/sh
if [ "$1" = "sync" ] && [ "$2" = "create" ]; then
  n=0
  [ -f "` + countFile + `" ] && n=$(cat "` + countFile + `")
  n=$((n + 1))
  echo "$n" > "` + countFile + `"
  if [ "$n" -lt 3 ]; then
    echo "unable to dial agent endpoint: unable to handshake with agent process: EOF (error output: exec request failed on channel 0)" >&2
    exit 1
  fi
fi
exit 0
`
		if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		stateDir := testhome.TempDir(t, "ms")
		if got, want := DataDir(stateDir), filepath.Join(stateDir, "mutagen"); got != want {
			t.Fatalf("DataDir(%q) = %q, want %q (must stay inside test state dir)", stateDir, got, want)
		}
		laptopDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(laptopDir, 0o700); err != nil {
			t.Fatal(err)
		}
		h, err := Start(context.Background(), StartOptions{
			StateDir:        stateDir,
			HostName:        "box",
			SessionID:       "abcd2345",
			SessionName:     "my-app",
			LaptopDir:       laptopDir,
			RemoteWorkspace: "/work/my-app",
			RemoteHome:      "/home/agent",
			BinOverride:     mockBin,
			SkipSSHSetup:    true,
		})
		if err != nil {
			t.Fatalf("Start with transient handshake retries: %v", err)
		}
		_ = h.Stop(context.Background())
		got, err := os.ReadFile(countFile)
		if err != nil || strings.TrimSpace(string(got)) != "3" {
			t.Fatalf("create attempts = %q (%v), want 3", strings.TrimSpace(string(got)), err)
		}
	})

	t.Run("does not retry non-handshake errors", func(t *testing.T) {
		tmp := t.TempDir()
		countFile := filepath.Join(tmp, "create.count")
		mockBin := filepath.Join(tmp, "mock-mutagen")
		script := `#!/bin/sh
if [ "$1" = "sync" ] && [ "$2" = "create" ]; then
  n=0
  [ -f "` + countFile + `" ] && n=$(cat "` + countFile + `")
  n=$((n + 1))
  echo "$n" > "` + countFile + `"
  echo "invalid ignore syntax" >&2
  exit 1
fi
exit 0
`
		if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		stateDir := testhome.TempDir(t, "ms")
		if got, want := DataDir(stateDir), filepath.Join(stateDir, "mutagen"); got != want {
			t.Fatalf("DataDir(%q) = %q, want %q (must stay inside test state dir)", stateDir, got, want)
		}
		laptopDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(laptopDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Start(context.Background(), StartOptions{
			StateDir:        stateDir,
			HostName:        "box",
			SessionID:       "abcd2345",
			SessionName:     "my-app",
			LaptopDir:       laptopDir,
			RemoteWorkspace: "/work/my-app",
			RemoteHome:      "/home/agent",
			BinOverride:     mockBin,
			SkipSSHSetup:    true,
		})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "sync_failed" || ue.Hint == "" {
			t.Fatalf("err = %#v, want sync_failed UserError with Hint", err)
		}
		got, rerr := os.ReadFile(countFile)
		if rerr != nil || strings.TrimSpace(string(got)) != "1" {
			t.Fatalf("non-handshake create attempts = %q (%v), want 1", strings.TrimSpace(string(got)), rerr)
		}
	})
}

func TestRunMutagenBoundsSubprocessWaitDelayAndRespectsStopDeadline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := "#!/bin/sh\n(sleep 8) &\nsleep 8\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := runMutagen(context.Background(), 200*time.Millisecond, mockBin, os.Environ(), "sync", "flush", "demo")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from runMutagen")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("runMutagen blocked for %v even with WaitDelay", elapsed)
	}

	// stopManagedSync honours the caller's deadline when ctx is not yet cancelled.
	dctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	startStop := time.Now()
	_ = stopManagedSync(dctx, filepath.Join(tmp, "data"), mockBin, os.Environ(), "demo", "t.box."+brand.Name)
	if elapsed := time.Since(startStop); elapsed > 6*time.Second {
		t.Fatalf("stopManagedSync ignored caller deadline and ran for %v", elapsed)
	}
}
