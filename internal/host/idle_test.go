package host

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestIdleDecide(t *testing.T) {
	const after = 30 * time.Minute
	t0 := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	boot := "boot-1"
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

	// The first check starts counting, and never powers off.
	st, off := IdleDecide(at(0), IdleState{}, boot, false, after)
	if off || !st.BusyAt.Equal(at(0)) || st.BootID != boot {
		t.Fatalf("first check: %+v, %v", st, off)
	}
	// Idle for less than the idle time: keep counting from the same start.
	st, off = IdleDecide(at(29), st, boot, false, after)
	if off || !st.BusyAt.Equal(at(0)) {
		t.Fatalf("at 29 min: %+v, %v", st, off)
	}
	// A client or a working session resets the count.
	st, off = IdleDecide(at(29), st, boot, true, after)
	if off || !st.BusyAt.Equal(at(29)) {
		t.Fatalf("busy: %+v, %v", st, off)
	}
	if _, off = IdleDecide(at(58), st, boot, false, after); off {
		t.Fatal("powered off 29 minutes after the last activity")
	}
	if _, off = IdleDecide(at(59), st, boot, false, after); !off {
		t.Fatal("did not power off 30 minutes after the last activity")
	}
	// A new boot starts again, whatever the old state says: the VM was
	// woken for a reason.
	st2, off := IdleDecide(at(500), st, "boot-2", false, after)
	if off || st2.BootID != "boot-2" || !st2.BusyAt.Equal(at(500)) {
		t.Fatalf("new boot: %+v, %v", st2, off)
	}
	// A clock that went backwards starts again too.
	if st3, off := IdleDecide(at(10), st, boot, false, after); off || !st3.BusyAt.Equal(at(10)) {
		t.Fatalf("clock back: %+v, %v", st3, off)
	}
}

func TestIdleInterval(t *testing.T) {
	for after, want := range map[time.Duration]time.Duration{
		2 * time.Minute: time.Minute, 10 * time.Minute: 2 * time.Minute, 30 * time.Minute: 5 * time.Minute, 4 * time.Hour: 5 * time.Minute,
	} {
		if got := IdleInterval(after); got != want {
			t.Errorf("IdleInterval(%v) = %v, want %v", after, got, want)
		}
	}
}

func TestIdleUnits(t *testing.T) {
	service, timer := IdleUnits("/h/bin/current/helper", 30*time.Minute)
	if !strings.Contains(service, "ExecStart=/h/bin/current/helper idle check --after 30m0s") || !strings.Contains(service, "Type=oneshot") {
		t.Fatalf("service:\n%s", service)
	}
	if !strings.Contains(timer, "OnUnitActiveSec=5m0s") || !strings.Contains(timer, "WantedBy=timers.target") {
		t.Fatalf("timer:\n%s", timer)
	}
	if !strings.Contains(service, brand.DisplayName) {
		t.Fatal("the unit should say whose it is")
	}
}

func TestIsClientCmdline(t *testing.T) {
	bin := "/home/u/.local/share/x/bin/v1/" + brand.HostBinary
	for cmdline, want := range map[string]bool{
		bin + "\x00bridge\x00":                      true,
		bin + "\x00bridge\x00--idle-exit\x0030\x00": true,
		bin + "\x00attach\x00abc\x00":               true,
		bin + "\x00holder\x00abc\x00":               false,
		"sshd: u@notty\x00":                         false,
		"/bin/sh\x00-c\x00" + bin + " bridge\x00":   false,
	} {
		if got := isClientCmdline([]byte(cmdline)); got != want {
			t.Errorf("%q: got %v", cmdline, got)
		}
	}
}

func TestWatchInput(t *testing.T) {
	pr, pw := io.Pipe()
	var fired atomic.Bool
	r := WatchInput(pr, 300*time.Millisecond, func() { fired.Store(true) })
	go func() { _, _ = io.Copy(io.Discard, r) }()
	// Pings keep it alive.
	for range 6 {
		time.Sleep(100 * time.Millisecond)
		_, _ = pw.Write([]byte("ping"))
	}
	if fired.Load() {
		t.Fatal("fired while input was arriving")
	}
	// Silence ends it.
	deadline := time.Now().Add(3 * time.Second)
	for !fired.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !fired.Load() {
		t.Fatal("did not fire after the input stopped")
	}
	_ = pw.Close()
}

func TestBridgeInputWithoutFlag(t *testing.T) {
	in := strings.NewReader("x")
	if BridgeInput(in, nil) != io.Reader(in) || BridgeInput(in, []string{"--idle-exit", "nope"}) != io.Reader(in) {
		t.Fatal("without a valid --idle-exit the input must be used as it is")
	}
}

func TestIdleCheckRefusesPoweroffWhenProcOrManifestUnreadable(t *testing.T) {
	setupEnv := func(t *testing.T) (poweroffMarker string) {
		t.Helper()
		root := t.TempDir()
		t.Setenv("HOME", root)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
		if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
			t.Fatal(err)
		}
		oldState, _ := json.Marshal(IdleState{BootID: BootID(), BusyAt: time.Now().UTC().Add(-time.Hour)})
		if err := os.WriteFile(idleStatePath(), oldState, 0o600); err != nil {
			t.Fatal(err)
		}
		poweroffMarker = filepath.Join(t.TempDir(), "poweroff-called")
		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", poweroffMarker)), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		return poweroffMarker
	}

	t.Run("unreadable_procRoot", func(t *testing.T) {
		marker := setupEnv(t)
		oldProc := procRoot
		procRoot = filepath.Join(t.TempDir(), "missing-proc")
		t.Cleanup(func() { procRoot = oldProc })

		if _, err := IdleCheck(5*time.Minute, time.Now().UTC()); err == nil {
			t.Fatal("IdleCheck succeeded when procRoot was unreadable, want error")
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("IdleCheck invoked poweroff despite unreadable procRoot: %v", err)
		}
	})

	t.Run("corrupt_session_manifest", func(t *testing.T) {
		marker := setupEnv(t)
		fakeProc := t.TempDir()
		oldProc := procRoot
		procRoot = fakeProc
		t.Cleanup(func() { procRoot = oldProc })

		const id = "crpt2345"
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Manifest(id), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := IdleCheck(5*time.Minute, time.Now().UTC()); err == nil {
			t.Fatal("IdleCheck succeeded with corrupt session manifest, want error")
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("IdleCheck invoked poweroff despite corrupt manifest: %v", err)
		}
	})
}

func TestIdleSetupSerialisesWithIdleLock(t *testing.T) {
	root := t.TempDir()
	rtDir := filepath.Join(root, "run")
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)
	if err := os.MkdirAll(filepath.Join(rtDir, "systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, "systemd", "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\nif [ \"$2\" = \"is-system-running\" ]; then echo running; fi\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	statePath := idleStatePath()
	if err := os.WriteFile(statePath, []byte(`{"boot_id":"b","busy_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockIdleOp(context.Background())
	if err != nil {
		t.Fatalf("lockIdleOp: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, serr := IdleSetup("30m")
		done <- serr
	}()

	select {
	case err := <-done:
		unlock()
		t.Fatalf("IdleSetup returned (%v) without waiting for idle.json.lock", err)
	case <-time.After(150 * time.Millisecond):
	}
	// While lock is held, IdleSetup must not have deleted idle.json yet.
	if _, err := os.Stat(statePath); err != nil {
		unlock()
		t.Fatalf("IdleSetup deleted idle.json while lock was held: %v", err)
	}
	unlock()

	if err := <-done; err != nil {
		t.Fatalf("IdleSetup after unlock: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected IdleSetup to reset idle.json after acquiring lock: %v", err)
	}
}

func TestRunIdleCheckValidatesFlagsAndRejectsStrayArgs(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	for _, args := range [][]string{
		{"check", "--bogus"},
		{"check", "extra"},
		{"check", "--after=nope"},
		{"check", "--after", "30m", "extra"},
		{"status", "extra"},
	} {
		if _, err := RunIdle(args); err == nil {
			t.Errorf("RunIdle(%v) succeeded, want usage/parse error", args)
		}
	}
	if d, err := parseIdleCheckArgs([]string{"--after=30m"}); err != nil || d != 30*time.Minute {
		t.Fatalf("parseIdleCheckArgs(--after=30m) = (%v, %v), want (30m, nil)", d, err)
	}
}

func TestHost2IdleQuotingDisableErrorsFootprintAndCorruptState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	rtDir := filepath.Join(home, "run")
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	// 1. IdleUnits quotes paths with spaces/quotes/% while keeping clean paths unquoted.
	svcClean, _ := IdleUnits("/usr/local/bin/helper", 30*time.Minute)
	if !strings.Contains(svcClean, "ExecStart=/usr/local/bin/helper idle check --after 30m0s") {
		t.Fatalf("clean path ExecStart:\n%s", svcClean)
	}
	svcSpaced, _ := IdleUnits(`/opt/my "dir"/100%/helper`, 30*time.Minute)
	if !strings.Contains(svcSpaced, `ExecStart="/opt/my \"dir\"/100%%/helper" idle check --after 30m0s`) {
		t.Fatalf("spaced path ExecStart:\n%s", svcSpaced)
	}

	// Set up fake systemd user socket + fake systemctl in PATH.
	if err := os.MkdirAll(filepath.Join(rtDir, "systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, "systemd", "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	sc := filepath.Join(binDir, "systemctl")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// 2. IdleSetup("never") returns an error when disable fails on an installed timer.
	if err := os.MkdirAll(userUnitDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	timerPath := filepath.Join(userUnitDir(), idleUnit("timer"))
	if err := os.WriteFile(timerPath, []byte("[Timer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$*\" in\n*is-system-running*) echo running; exit 0;;\n*disable*) echo 'disable failed' >&2; exit 1;;\n*) exit 0;;\nesac\n"
	if err := os.WriteFile(sc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleSetup("never"); err == nil || !strings.Contains(err.Error(), "disable") {
		t.Fatalf("IdleSetup(never) with failing disable = %v, want disable error", err)
	}
	_ = os.Remove(timerPath)

	// 3. IdleSetup(30m) propagates RecordFootprint failure BEFORE writing unit files.
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.FootprintFile(), []byte("{corrupt-footprint"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleSetup("30m"); err == nil || !strings.Contains(err.Error(), "footprint") {
		t.Fatalf("IdleSetup(30m) with corrupt footprint = %v, want footprint error", err)
	}
	if exists(filepath.Join(userUnitDir(), idleUnit("service"))) || exists(timerPath) {
		t.Fatal("IdleSetup wrote idle units even though RecordFootprint failed")
	}

	// 4. IdleCheck returns an error on corrupt idle.json instead of silently overwriting it.
	if err := os.WriteFile(idleStatePath(), []byte("{corrupt-idle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleCheck(30*time.Minute, time.Now()); err == nil || !strings.Contains(err.Error(), "parse idle state") {
		t.Fatalf("IdleCheck(corrupt idle.json) = %v, want parse error", err)
	}

	// 5. IdleDoctor and idle status probe `sudo -n -l -l systemctl poweroff`,
	// inspect verbose rule authentication options, and distinguish allowed,
	// refused, and unreadable/unestablished permission outcomes.
	svc, _ := IdleUnits("/usr/local/bin/helper", 30*time.Minute)
	if err := os.WriteFile(filepath.Join(userUnitDir(), idleUnit("service")), []byte(svc), 0o644); err != nil {
		t.Fatal(err)
	}
	sudoBin := filepath.Join(binDir, "sudo")
	// Least-privilege sudo: permits `-n -l -l systemctl poweroff` with Options: !authenticate.
	allowScript := `#!/bin/sh
if [ "$*" = "-n -l -l systemctl poweroff" ]; then
cat <<'EOF'
Sudoers entry: /etc/sudoers.d/poweroff
    RunAsUsers: root
    Options: setenv, !authenticate
    Commands:
	/usr/bin/systemctl poweroff
    Matched: /usr/bin/systemctl poweroff
EOF
exit 0
fi
echo 'sudo: a password is required' >&2
exit 1
`
	if err := os.WriteFile(sudoBin, []byte(allowScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if chks := IdleDoctor(); len(chks) != 1 || !chks[0].OK {
		t.Fatalf("IdleDoctor(least-privilege sudo) = %+v, want OK", chks)
	}
	if msg, err := RunIdle([]string{"status"}); err != nil || !strings.HasSuffix(msg, "passwordless sudo: true") {
		t.Fatalf("RunIdle(status, allowed) = (%q, %v), want true", msg, err)
	}
	// Unrelated NOPASSWD entry allows listing under listpw=any, while the matched
	// poweroff rule omits !authenticate: must NOT report OK/true.
	noAuthOptScript := `#!/bin/sh
if [ "$*" = "-n -l -l systemctl poweroff" ]; then
cat <<'EOF'
Sudoers entry: /etc/sudoers
    RunAsUsers: ALL
    Commands:
	ALL
    Matched: /usr/bin/systemctl poweroff
EOF
exit 0
fi
exit 1
`
	if err := os.WriteFile(sudoBin, []byte(noAuthOptScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if chks := IdleDoctor(); len(chks) != 1 || chks[0].OK || !strings.Contains(chks[0].Detail, "could not check") || !strings.Contains(chks[0].Detail, "!authenticate") {
		t.Fatalf("IdleDoctor(rule without !authenticate) = %+v, want unknown detail", chks)
	}
	if msg, err := RunIdle([]string{"status"}); err != nil || !strings.Contains(msg, "passwordless sudo: unknown (") {
		t.Fatalf("RunIdle(status, without !authenticate) = (%q, %v), want unknown", msg, err)
	}
	// Matched rule explicitly declares Options: authenticate (PASSWD:): refused.
	explicitAuthScript := `#!/bin/sh
if [ "$*" = "-n -l -l systemctl poweroff" ]; then
cat <<'EOF'
Sudoers entry: /etc/sudoers.d/poweroff
    RunAsUsers: root
    Options: authenticate
    Commands:
	/usr/bin/systemctl poweroff
    Matched: /usr/bin/systemctl poweroff
EOF
exit 0
fi
exit 1
`
	if err := os.WriteFile(sudoBin, []byte(explicitAuthScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if chks := IdleDoctor(); len(chks) != 1 || chks[0].OK || !strings.Contains(chks[0].Detail, "not allowed without a password") {
		t.Fatalf("IdleDoctor(explicit authenticate) = %+v, want refused detail", chks)
	}
	if msg, err := RunIdle([]string{"status"}); err != nil || !strings.HasSuffix(msg, "passwordless sudo: false") {
		t.Fatalf("RunIdle(status, explicit authenticate) = (%q, %v), want false", msg, err)
	}
	// Non-verbose listing output (e.g. older sudo ignoring repeated -l): unknown.
	nonVerboseScript := "#!/bin/sh\necho '/usr/bin/systemctl poweroff'\nexit 0\n"
	if err := os.WriteFile(sudoBin, []byte(nonVerboseScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if chks := IdleDoctor(); len(chks) != 1 || chks[0].OK || !strings.Contains(chks[0].Detail, "could not check") {
		t.Fatalf("IdleDoctor(non-verbose) = %+v, want unknown detail", chks)
	}
	if msg, err := RunIdle([]string{"status"}); err != nil || !strings.Contains(msg, "passwordless sudo: unknown (") {
		t.Fatalf("RunIdle(status, non-verbose) = (%q, %v), want unknown", msg, err)
	}
	// Refusal: password required.
	if err := os.WriteFile(sudoBin, []byte("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	chksRefused := IdleDoctor()
	if len(chksRefused) != 1 || chksRefused[0].OK || !strings.Contains(chksRefused[0].Detail, "not allowed without a password") {
		t.Fatalf("IdleDoctor(refused) = %+v, want refused detail", chksRefused)
	}
	wantFix := "Allow your user `sudo -n systemctl poweroff`, or turn it off with `" + brand.Name + " host set <host> idle=never`."
	if chksRefused[0].Fix != wantFix {
		t.Fatalf("IdleDoctor Fix = %q, want %q", chksRefused[0].Fix, wantFix)
	}
	// Unreadable sudoers / probe failure: distinct from refusal.
	if err := os.WriteFile(sudoBin, []byte("#!/bin/sh\necho 'sudo: parse error in /etc/sudoers' >&2\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	chksUnknown := IdleDoctor()
	if len(chksUnknown) != 1 || chksUnknown[0].OK || !strings.Contains(chksUnknown[0].Detail, "could not check") {
		t.Fatalf("IdleDoctor(unreadable) = %+v, want unreadable detail", chksUnknown)
	}
	if msg, err := RunIdle([]string{"status"}); err != nil || !strings.Contains(msg, "passwordless sudo: unknown (") {
		t.Fatalf("RunIdle(status, unreadable) = (%q, %v), want unknown", msg, err)
	}
}
