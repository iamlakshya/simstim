//go:build unix

package guest

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

func writeFakeGuestHolderBin(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-holder")
	// Emits a single GuestEvent JSON line on fd 3 (GUEST_EVENTS_FD=3) and sleeps
	// until SIGTERM so startHolder completes cleanly without starting a real PTY.
	script := `#!/bin/sh
trap 'kill "$pid" 2>/dev/null; exit 0' TERM INT
printf '{"type":"started","holder_pid":%d,"agent_pid":%d,"cols":80,"rows":24}\n' "$$" "$$" >&3
sleep 60 &
pid=$!
wait "$pid"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestStartHolderMonotonicInitAndRejectsDuplicateSession(t *testing.T) {
	// prepareFirstSessionEnv updates process HOME; restore it after the test so
	// later tests invoking `go build` keep GOPATH/GOMODCACHE intact.
	t.Setenv("HOME", os.Getenv("HOME"))

	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeBin := writeFakeGuestHolderBin(t, tmp)
	t.Setenv(brand.Env("GUEST_HELPER"), fakeBin)

	r := &runner{
		runDir:   runDir,
		holders:  map[string]*managedHolder{},
		starting: map[string]struct{}{},
		managed:  map[int]struct{}{},
	}
	defer r.stopHolders(time.Second)

	replied1 := make(chan struct{})
	close(replied1)
	res1, perr := r.startHolder(context.Background(), StartReq{
		Session:        "sess1111",
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Cwd:            tmp,
		WorkspaceGuest: "/work",
		Env:            []string{"HOME=" + home, "KEEP_ME=1"},
		Keep:           []string{".config/state.db"},
		CacheDirs:      []string{"/cache/npm"},
	}, replied1)
	if perr != nil || res1 == nil {
		t.Fatalf("first startHolder: res=%+v err=%+v", res1, perr)
	}

	// Attempting to start the same active session ID must be rejected without
	// overwriting the existing holder entry.
	origHolder := r.holders["sess1111"]
	repliedDup := make(chan struct{})
	close(repliedDup)
	if _, dupErr := r.startHolder(context.Background(), StartReq{
		Session: "sess1111",
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
		Cwd:     tmp,
	}, repliedDup); dupErr == nil || dupErr.Code != "already_exists" {
		t.Fatalf("duplicate startHolder err = %+v, want already_exists", dupErr)
	}
	if r.holders["sess1111"] != origHolder {
		t.Fatal("duplicate startHolder overwrote existing holder entry")
	}

	// Kill the initial holder so len(r.holders) drops to 0.
	r.killHolder(KillSessionReq{Session: "sess1111", GraceMS: 500})
	if len(r.holders) != 0 {
		t.Fatalf("len(r.holders) after killHolder = %d, want 0", len(r.holders))
	}

	// Spawning a new session must NOT re-run first-session init or wipe saved
	// sandbox config, and must allocate a per-session socket (not holder.sock).
	replied2 := make(chan struct{})
	close(replied2)
	res2, perr2 := r.spawnHolder(context.Background(), SpawnReq{
		Session: "sess2222",
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
	}, replied2)
	if perr2 != nil || res2 == nil {
		t.Fatalf("spawnHolder after killHolder: res=%+v err=%+v", res2, perr2)
	}

	r.mu.Lock()
	gotWorkspace := r.workspaceGuest
	gotKeep := slices.Clone(r.keepFiles)
	gotCaches := slices.Clone(r.cacheDirs)
	gotBaseEnv := slices.Clone(r.baseEnv)
	gotHolder := r.holders["sess2222"]
	r.mu.Unlock()

	if gotWorkspace != "/work" {
		t.Errorf("workspaceGuest wiped after killHolder+spawn: got %q, want /work", gotWorkspace)
	}
	if !slices.Equal(gotKeep, []string{".config/state.db"}) {
		t.Errorf("keepFiles wiped after killHolder+spawn: got %v", gotKeep)
	}
	if !slices.Equal(gotCaches, []string{"/cache/npm"}) {
		t.Errorf("cacheDirs wiped after killHolder+spawn: got %v", gotCaches)
	}
	if !slices.Contains(gotBaseEnv, "KEEP_ME=1") {
		t.Errorf("baseEnv wiped after killHolder+spawn: got %v", gotBaseEnv)
	}
	if gotHolder == nil || strings.HasSuffix(gotHolder.sock, "/holder.sock") {
		t.Errorf("spawned holder reused first holder.sock: %+v", gotHolder)
	}
}

func TestRunConnReturnsBrowserHelperError(t *testing.T) {
	runDir := t.TempDir()
	// Pre-create a non-empty directory named "browser" so atomic rename fails.
	blocker := filepath.Join(runDir, "browser", "occupied")
	if err := os.MkdirAll(blocker, 0o700); err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	err := RunConnWithOptions(c1, runDir, RunOptions{MicroVM: true})
	if err == nil || !strings.Contains(err.Error(), "browser helper") {
		t.Fatalf("RunConnWithOptions err = %v, want browser helper error", err)
	}
}

func TestRunConnJoinsLoopbackServicesOnPartialListenFailure(t *testing.T) {
	runDir := t.TempDir()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Proxy binds cleanly on an ephemeral port and launches px.Serve, while DNS
	// fails on an invalid port; RunConnWithOptions must cancel & join px.Serve
	// before returning the error.
	err := RunConnWithOptions(c1, runDir, RunOptions{
		Proxy:      true,
		ProxyAddrs: []string{"127.0.0.1:0"},
		DNS:        true,
		DNSAddr:    "127.0.0.1:999999",
	})
	if err == nil {
		t.Fatal("RunConnWithOptions with invalid DNSAddr = nil, want error")
	}
}
