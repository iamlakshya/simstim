package mutagen

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestSessionNameAvoidsCollisions(t *testing.T) {
	a := SessionName("dev_box", "abcd2345")
	b := SessionName("dev-box", "abcd2345")
	if a == b {
		t.Fatalf("punctuation variants collided: %q == %q", a, b)
	}
	if a != SessionName("dev_box", "abcd2345") {
		t.Fatalf("SessionName is not deterministic: %q", a)
	}

	longHost := strings.Repeat("host-segment-", 8)
	l1 := SessionName(longHost, "sess-1")
	l2 := SessionName(longHost, "sess-2")
	if l1 == l2 {
		t.Fatalf("long host names collided across session IDs: %q", l1)
	}
	for _, n := range []string{a, b, l1, l2} {
		if len(n) == 0 || len(n) > 63 {
			t.Fatalf("SessionName %q length = %d, want 1..63", n, len(n))
		}
		if strings.HasPrefix(n, "-") || strings.HasSuffix(n, "-") {
			t.Fatalf("SessionName %q has leading/trailing dash", n)
		}
	}
}

func TestStartCancelledCleanupTerminatesAndStopsDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	flushStarted := filepath.Join(tmp, "flush.started")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ "$1" = "sync" ] && [ "$2" = "flush" ]; then
  : > '` + flushStarted + `'
  sleep 5
  exit 1
fi
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	stateDir := testhome.TempDir(t, "mc")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(flushStarted); err == nil {
				cancel()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
	}()

	h, err := Start(ctx, StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "canc1234",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	if err == nil || h != nil {
		t.Fatalf("Start on cancelled flush = (%v, %v), want error", h, err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after failed Start = %+v, want empty", active)
	}
	target := "canc1234.box." + brand.Name
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "" {
		t.Fatalf("LookupSessionHome after failed Start = %q, want empty", home)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	out := string(logged)
	name := SessionName("box", "canc1234")
	if !strings.Contains(out, "sync terminate "+name) {
		t.Fatalf("cancelled Start cleanup missed sync terminate:\n%s", out)
	}
	if !strings.Contains(out, "daemon stop") {
		t.Fatalf("cancelled Start cleanup missed daemon stop:\n%s", out)
	}
}

func TestStartFailsWhenSessionsRegistryUnwritable(t *testing.T) {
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

	stateDir := testhome.TempDir(t, "mr")
	dataDir := DataDir(stateDir)
	// Block atomic rename onto sessions.json by creating a directory there.
	if err := os.MkdirAll(SessionsPath(dataDir), 0o700); err != nil {
		t.Fatal(err)
	}
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "regfail1",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	var ue *client.UserError
	if h != nil || !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start with unwritable sessions.json = (%v, %#v), want sync_failed", h, err)
	}
	target := "regfail1.box." + brand.Name
	if home := LookupSessionHome(HomesPath(dataDir), target); home != "" {
		t.Fatalf("homes.json leaked %q after registration failure", home)
	}
}

func TestStopKeepsStateAndRemainsRetryableOnTerminateFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	failFlag := filepath.Join(tmp, "fail-terminate")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ "$1" = "sync" ] && [ "$2" = "terminate" ] && [ -f '` + failFlag + `' ]; then
  echo "daemon connection refused" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	stateDir := testhome.TempDir(t, "mt")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "retry123",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Make terminate fail.
	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(context.Background()); err == nil {
		t.Fatal("first Stop unexpectedly succeeded while terminate failed")
	}
	if active := ListActive(stateDir); len(active) != 1 {
		t.Fatalf("ListActive after failed Stop = %+v, want 1 preserved entry", active)
	}
	target := "retry123.box." + brand.Name
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "/home/agent" {
		t.Fatalf("home after failed Stop = %q, want /home/agent", home)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop ran despite failed sync terminate:\n%s", string(logged))
	}

	// Clear failure flag and retry Handle.Stop: must retry and succeed.
	if err := os.Remove(failFlag); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(context.Background()); err != nil {
		t.Fatalf("retry Handle.Stop: %v", err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after retry Stop = %+v, want empty", active)
	}
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "" {
		t.Fatalf("home after retry Stop = %q, want empty", home)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop missing after successful retry:\n%s", string(logged))
	}
}

func TestFailedStartKeepsStateWhenCleanupTerminateFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	failFlag := filepath.Join(tmp, "fail-terminate")
	createdFlag := filepath.Join(tmp, "created")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ "$1" = "sync" ] && [ "$2" = "create" ]; then
  : > '` + createdFlag + `'
  exit 0
fi
if [ "$1" = "sync" ] && [ "$2" = "flush" ]; then
  echo "initial flush failed" >&2
  exit 1
fi
if [ "$1" = "sync" ] && [ "$2" = "terminate" ] && [ -f '` + createdFlag + `' ] && [ -f '` + failFlag + `' ]; then
  echo "daemon connection refused" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := testhome.TempDir(t, "mf")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "flshfail",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	var ue *client.UserError
	if h != nil || !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start on failed flush = (%v, %#v), want sync_failed", h, err)
	}
	// Cleanup's sync terminate failed with a non-missing error, so ownership
	// state must remain on disk and daemon stop must not have run.
	if active := ListActive(stateDir); len(active) != 1 || active[0].SessionID != "flshfail" {
		t.Fatalf("ListActive after failed cleanup terminate = %+v, want preserved flshfail entry", active)
	}
	target := "flshfail.box." + brand.Name
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "/home/agent" {
		t.Fatalf("LookupSessionHome after failed cleanup terminate = %q, want /home/agent", home)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop ran despite failed cleanup sync terminate:\n%s", string(logged))
	}

	// Once terminate works again, StopForSession can retry and clean up cleanly.
	if err := os.Remove(failFlag); err != nil {
		t.Fatal(err)
	}
	if err := StopForSession(context.Background(), stateDir, "box", "flshfail"); err != nil {
		t.Fatalf("StopForSession retry: %v", err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after StopForSession retry = %+v, want empty", active)
	}
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "" {
		t.Fatalf("LookupSessionHome after StopForSession retry = %q, want empty", home)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop missing after StopForSession retry:\n%s", string(logged))
	}
}

func TestFailedStartClearsStateWhenCleanupReportsMissingSync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ "$1" = "sync" ] && [ "$2" = "create" ]; then
  echo "invalid endpoint" >&2
  exit 1
fi
if [ "$1" = "sync" ] && [ "$2" = "terminate" ]; then
  echo "Error: unable to locate requested sessions" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	stateDir := testhome.TempDir(t, "mm")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "miss1234",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	var ue *client.UserError
	if h != nil || !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start on failed create = (%v, %#v), want sync_failed", h, err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after missing-sync cleanup = %+v, want empty", active)
	}
	target := "miss1234.box." + brand.Name
	if home := LookupSessionHome(HomesPath(DataDir(stateDir)), target); home != "" {
		t.Fatalf("LookupSessionHome after missing-sync cleanup = %q, want empty", home)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop missing after missing-sync cleanup:\n%s", string(logged))
	}
}

func TestConcurrentRegistryUpdatesAndDaemonStopCoordination(t *testing.T) {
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

	stateDir := testhome.TempDir(t, "mp")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	const n = 8
	handles := make([]*Handle, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			h, err := Start(context.Background(), StartOptions{
				StateDir:        stateDir,
				HostName:        "box",
				SessionID:       fmt.Sprintf("conc%04d", idx),
				LaptopDir:       laptopDir,
				RemoteWorkspace: "/work/app",
				RemoteHome:      fmt.Sprintf("/home/user/s%d", idx),
				BinOverride:     mockBin,
				SkipSSHSetup:    true,
			})
			handles[idx], errs[idx] = h, err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Start %d: %v", i, err)
		}
	}
	if active := ListActive(stateDir); len(active) != n {
		t.Fatalf("ListActive after %d concurrent starts = %d, want %d", n, len(active), n)
	}
	for i := range n {
		target := fmt.Sprintf("conc%04d.box.%s", i, brand.Name)
		wantHome := fmt.Sprintf("/home/user/s%d", i)
		if got := LookupSessionHome(HomesPath(DataDir(stateDir)), target); got != wantHome {
			t.Fatalf("LookupSessionHome(%s) = %q, want %q", target, got, wantHome)
		}
	}

	// Stop all but one: daemon stop must NOT run while one remains active.
	for i := range n - 1 {
		if err := handles[i].Stop(context.Background()); err != nil {
			t.Fatalf("Stop %d: %v", i, err)
		}
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop ran while session %d was still active:\n%s", n-1, string(logged))
	}
	if err := handles[n-1].Stop(context.Background()); err != nil {
		t.Fatalf("Stop last: %v", err)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop missing after stopping last session:\n%s", string(logged))
	}
}

func TestRenderWindowsWrappersQuotesPercentAndRejectsUnsafePaths(t *testing.T) {
	sshBody, scpBody, err := renderWindowsWrappers(`C:\Users\100%dev\bin.exe`, `C:\Users\100%dev\ssh.cfg`, `C:\Users\100%dev\homes.json`)
	if err != nil {
		t.Fatalf("renderWindowsWrappers valid percent path: %v", err)
	}
	if !strings.Contains(sshBody, "setlocal DisableDelayedExpansion\r\n") {
		t.Fatalf("ssh.cmd missing DisableDelayedExpansion:\n%s", sshBody)
	}
	if !strings.Contains(sshBody, `"C:\Users\100%%dev\bin.exe"`) || !strings.Contains(sshBody, `"C:\Users\100%%dev\ssh.cfg"`) {
		t.Fatalf("ssh.cmd did not double percent signs:\n%s", sshBody)
	}
	if !strings.Contains(scpBody, `"C:\Users\100%%dev\homes.json"`) {
		t.Fatalf("scp.cmd did not double percent signs:\n%s", scpBody)
	}

	for _, bad := range []string{
		`C:\bad"quote\bin.exe`,
		"C:\\bad\nline\\bin.exe",
		"C:\\bad\rline\\bin.exe",
		"C:\\bad\x00nul\\bin.exe",
	} {
		if _, _, err := renderWindowsWrappers(bad, `C:\ok\cfg`, `C:\ok\homes`); err == nil {
			t.Errorf("renderWindowsWrappers accepted unsafe exePath %q", bad)
		}
		if _, _, err := renderWindowsWrappers(`C:\ok\bin.exe`, bad, `C:\ok\homes`); err == nil {
			t.Errorf("renderWindowsWrappers accepted unsafe cfgPath %q", bad)
		}
		if _, _, err := renderWindowsWrappers(`C:\ok\bin.exe`, `C:\ok\cfg`, bad); err == nil {
			t.Errorf("renderWindowsWrappers accepted unsafe homesPath %q", bad)
		}
	}
}
