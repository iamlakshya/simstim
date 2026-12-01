package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSSHWriteConfigAtomicUnderConcurrency(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
	h1 := Host{Name: "box", SSH: "box", Trusted: false}
	h2 := Host{Name: "box", SSH: "box", Trusted: true}
	path, err := st.writeWrapper(h1)
	if err != nil {
		t.Fatalf("initial writeWrapper: %v", err)
	}

	stop := make(chan struct{})
	var emptyReads int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			b, rerr := os.ReadFile(path)
			if rerr == nil && (len(b) == 0 || !strings.Contains(string(b), "ForwardAgent no")) {
				emptyReads++
			}
		}
	}()

	for i := range 80 {
		h := h1
		if i%2 == 1 {
			h = h2
		}
		if _, err := st.writeWrapper(h); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("writeWrapper(%d): %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	if emptyReads > 0 {
		t.Fatalf("observed %d empty or partial wrapper reads during concurrent writes", emptyReads)
	}
}

func TestSSHCommandAndVerboseLogEnforceUntrustedSetEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ssh stub test")
	}
	dir := t.TempDir()
	homeDir := filepath.Join(dir, "home")
	userSSH := filepath.Join(homeDir, ".ssh")
	if err := os.MkdirAll(userSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "Host box.invalid\n    SetEnv SECRET_TOKEN=1\n"
	if err := os.WriteFile(filepath.Join(userSSH, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewStore(Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    homeDir,
		RuntimeDir: filepath.Join(dir, "run"),
	})
	s := &SSH{
		Host:  Host{Name: "box", SSH: "box.invalid", Trusted: false},
		Store: st,
	}
	ctx := context.Background()
	var ue *UserError
	if _, err := s.Command(ctx, "true"); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Command with SetEnv on untrusted = %#v, want grant_refused", err)
	}
	if _, err := s.VerboseLog(ctx); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("VerboseLog with SetEnv on untrusted = %#v, want grant_refused", err)
	}
}

func TestSSHConfigHostsBareEqualsCyclicIncludeAndScopedStore(t *testing.T) {
	dir := t.TempDir()
	homeDir := filepath.Join(dir, "home")
	sshDir := filepath.Join(homeDir, ".ssh")
	incDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Bare "=" line must not panic, and cyclic Includes must not loop or blow up.
	mainCfg := "=\n  =  \nInclude conf.d/*.conf\nHost alpha\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range maxSSHConfigFiles + 20 {
		p := filepath.Join(incDir, fmt.Sprintf("%03d.conf", i))
		content := fmt.Sprintf("Include ../config\nHost h%03d\n", i)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := NewStore(Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    homeDir,
		RuntimeDir: filepath.Join(dir, "run"),
	})
	hosts := st.SSHConfigHosts()
	if len(hosts) != maxSSHConfigFiles {
		t.Fatalf("SSHConfigHosts returned %d hosts, want %d (main config + %d includes)", len(hosts), maxSSHConfigFiles, maxSSHConfigFiles-1)
	}
	if !slices.Contains(hosts, "alpha") {
		t.Fatalf("SSHConfigHosts dropped trailing Host alpha from parent config after bounded Includes: %v", hosts)
	}
	lastIncluded := fmt.Sprintf("h%03d", maxSSHConfigFiles-2)
	if !slices.Contains(hosts, lastIncluded) {
		t.Fatalf("SSHConfigHosts skipped scanning the %dth config file (%s): %v", maxSSHConfigFiles, lastIncluded, hosts)
	}
}

func TestSSHCommandAndPathWordCleanBeforeLeadingDashCheck(t *testing.T) {
	gotSSH := SSHCommand("\x07-oProxyCommand=id")
	if !strings.HasPrefix(gotSSH, "ssh -- ") {
		t.Fatalf("SSHCommand with hidden control rune = %q, want prefix %q", gotSSH, "ssh -- ")
	}
	gotSSHZW := SSHCommand("\u200b-oProxyCommand=id")
	if !strings.HasPrefix(gotSSHZW, "ssh -- ") {
		t.Fatalf("SSHCommand with zero-width rune = %q, want prefix %q", gotSSHZW, "ssh -- ")
	}
	gotPath := pathWord("\x07-rf")
	if !strings.HasPrefix(gotPath, "./-rf") {
		t.Fatalf("pathWord with hidden control rune = %q, want prefix ./-rf", gotPath)
	}
	gotG := sshGCommand("\x07-oProxyCommand=id")
	if !strings.HasPrefix(gotG, "ssh -G -- ") {
		t.Fatalf("sshGCommand with hidden control rune = %q, want prefix %q", gotG, "ssh -G -- ")
	}
}

func TestSSHRunBoundsOutputAndControlMasterUsesDoubleDash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ssh stub test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(dir, "args.log")
	stub := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
for a in "$@"; do
  if [ "$a" = "-O" ]; then
    echo "Master running (pid=12345)"
    exit 0
  fi
  if [ "$a" = "-v" ]; then
    for next in "$@"; do
      if [ "$prev" = "-E" ]; then
        head -c 5242880 /dev/zero | tr '\0' 'v' > "$next"
      fi
      prev="$next"
    done
    exit 0
  fi
done
head -c 9437184 /dev/zero | tr '\0' 'a'
`, argsLog)
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	st := NewStore(Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
	s := &SSH{
		Host:  Host{Name: "box", SSH: "-weird", Trusted: true},
		Store: st,
	}

	// 1. Run must bound stdout and stop runaway commands.
	out, err := s.Run(context.Background(), "flood", nil)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "ssh_output_too_large" || ue.Hint == "" {
		t.Fatalf("Run flood err = %#v, want UserError{Code:ssh_output_too_large}", err)
	}
	if int64(len(out)) > maxSSHRunStdout {
		t.Fatalf("Run buffered %d bytes, above cap %d", len(out), maxSSHRunStdout)
	}

	// 2. VerboseLog must bound log file reads.
	vlog, err := s.VerboseLog(context.Background())
	if err != nil {
		t.Fatalf("VerboseLog: %v", err)
	}
	if int64(len(vlog)) > maxVerboseSSHLogBytes {
		t.Fatalf("VerboseLog read %d bytes, above cap %d", len(vlog), maxVerboseSSHLogBytes)
	}

	// 3. CheckMaster and ExitMaster must pass "--" before s.Host.SSH.
	if ok, pid := s.CheckMaster(context.Background()); !ok || pid != 12345 {
		t.Fatalf("CheckMaster = (%v, %d), want (true, 12345)", ok, pid)
	}
	s.ExitMaster(context.Background())
	logged, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "-O check -- -weird") {
		t.Fatalf("CheckMaster args missing -- before target:\n%s", logged)
	}
	if !strings.Contains(string(logged), "-O exit -- -weird") {
		t.Fatalf("ExitMaster args missing -- before target:\n%s", logged)
	}
}

func TestCheckForwardHonorsCancellationAndDoubleDashHint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ssh stub test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\nsleep 10\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := &SSH{Host: Host{Name: "box", SSH: "-dash"}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	err := s.checkForward(ctx, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("checkForward cancelled err = %#v, want context.DeadlineExceeded", err)
	}
}

func TestInspectSSHConfigFailsClosedWhenOverflowExitsZero(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ssh stub test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Emit > maxSSHInspectOutput bytes followed by a forbidden SetEnv and exit 0
	// immediately so cmd.Run() can succeed with overflow == true.
	stub := fmt.Sprintf(`#!/bin/sh
head -c %d /dev/zero | tr '\0' 'x'
printf '\nsetenv SECRET=1\nremoteforward 8080 127.0.0.1:8080\n'
exit 0
`, maxSSHInspectOutput+4096)
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := &SSH{Host: Host{Name: "box", SSH: "box.invalid", Trusted: false}}
	var ue *UserError
	if err := s.checkUntrustedSetEnv(context.Background(), nil); !errors.As(err, &ue) || ue.Code != "ssh_config_read" {
		t.Fatalf("checkUntrustedSetEnv on overflowing exit-0 ssh -G = %#v, want UserError{Code:ssh_config_read}", err)
	}
	if err := s.checkForward(context.Background(), nil); !errors.As(err, &ue) || ue.Code != "ssh_config_read" {
		t.Fatalf("checkForward on overflowing exit-0 ssh -G = %#v, want UserError{Code:ssh_config_read}", err)
	}
}
