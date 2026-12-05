package client

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

func TestParseEditor(t *testing.T) {
	cases := []struct {
		raw, want string
	}{
		{"", ""},
		{"code", EditorCode},
		{"CODE", EditorCode},
		{" cursor ", EditorCursor},
		{"Zed", EditorZed},
	}
	for _, tc := range cases {
		got, err := ParseEditor(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("ParseEditor(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
	_, err := ParseEditor("vim")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "bad_editor" || ue.Kind != KindUsage {
		t.Fatalf("ParseEditor(vim) = %+v, want bad_editor KindUsage", err)
	}
}

func TestResolveEditor(t *testing.T) {
	has := func(avail ...string) func(string) (string, error) {
		return func(name string) (string, error) {
			if slices.Contains(avail, name) {
				return "/usr/local/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
	}

	// Flag beats config and auto-detect.
	name, bin, err := ResolveEditor("zed", "cursor", has("code", "cursor", "zed"))
	if err != nil || name != "zed" || bin != "/usr/local/bin/zed" {
		t.Fatalf("flag precedence = (%q, %q, %v)", name, bin, err)
	}
	// Config beats auto-detect.
	name, bin, err = ResolveEditor("", "cursor", has("code", "cursor"))
	if err != nil || name != "cursor" || bin != "/usr/local/bin/cursor" {
		t.Fatalf("config precedence = (%q, %q, %v)", name, bin, err)
	}
	// Auto-detect picks in order: code, cursor, zed.
	name, bin, err = ResolveEditor("", "", has("zed", "cursor"))
	if err != nil || name != "cursor" || bin != "/usr/local/bin/cursor" {
		t.Fatalf("auto-detect = (%q, %q, %v)", name, bin, err)
	}
	// Missing explicit editor reports editor_not_found.
	_, _, err = ResolveEditor("zed", "", has("code"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "editor_not_found" {
		t.Fatalf("missing flag editor = %+v", err)
	}
	// Missing configured editor reports editor_not_found.
	_, _, err = ResolveEditor("", "cursor", has("code"))
	if !errors.As(err, &ue) || ue.Code != "editor_not_found" {
		t.Fatalf("missing config editor = %+v", err)
	}
	// Nothing on PATH reports no_editor.
	_, _, err = ResolveEditor("", "", has())
	if !errors.As(err, &ue) || ue.Code != "no_editor" {
		t.Fatalf("no editor = %+v", err)
	}
}

func TestEditorWorkspaceAndLaunchArgs(t *testing.T) {
	walled := Session{
		ID:   "abcd2345",
		Cwd:  "/home/dev/host-path",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: api.LevelProcess, WorkspaceGuest: "/work/app"},
	}
	if got := EditorWorkspace(walled); got != "/work/app" {
		t.Errorf("walled workspace = %q, want /work/app", got)
	}
	unwalled := Session{ID: "abcd2345", Cwd: "/home/dev/src/app"}
	if got := EditorWorkspace(unwalled); got != "/home/dev/src/app" {
		t.Errorf("unwalled workspace = %q", got)
	}
	if got := EditorWorkspace(Session{ID: "abcd2345"}); got != "/" {
		t.Errorf("empty workspace = %q, want /", got)
	}

	sshHost, err := EditorSSHHost("my-vps", walled)
	if err != nil || sshHost != "abcd2345.my-vps."+brand.Name {
		t.Fatalf("EditorSSHHost = (%q, %v)", sshHost, err)
	}
	if _, err := EditorSSHHost("Bad_Host", walled); err == nil {
		t.Error("EditorSSHHost accepted invalid host name")
	}

	codeArgs, err := EditorLaunchArgs(EditorCode, sshHost, "/work/app")
	if err != nil || !slices.Equal(codeArgs, []string{"--remote", "ssh-remote+" + sshHost, "/work/app"}) {
		t.Errorf("code args = (%v, %v)", codeArgs, err)
	}
	cursorArgs, err := EditorLaunchArgs(EditorCursor, sshHost, "/work/app")
	if err != nil || !slices.Equal(cursorArgs, []string{"--remote", "ssh-remote+" + sshHost, "/work/app"}) {
		t.Errorf("cursor args = (%v, %v)", cursorArgs, err)
	}
	zedArgs, err := EditorLaunchArgs(EditorZed, sshHost, "/work/my app")
	wantZed := []string{"ssh://" + sshHost + "/work/my%20app"}
	if err != nil || !slices.Equal(zedArgs, wantZed) {
		t.Errorf("zed args = (%v, %v), want %v", zedArgs, err, wantZed)
	}
	zedRel, err := EditorLaunchArgs(EditorZed, sshHost, "~/src/app")
	wantZedRel := []string{"ssh://" + sshHost + "/~/src/app"}
	if err != nil || !slices.Equal(zedRel, wantZedRel) {
		t.Errorf("zed relative args = (%v, %v), want %v", zedRel, err, wantZedRel)
	}
}

func TestOpenSessionInEditorNoticeShownOnce(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	host := Host{Name: "my-vps", SSH: "my-vps"}
	sess := Session{ID: "abcd2345", Name: "auth-fix", Cwd: "/home/dev/src/app"}
	look := func(name string) (string, error) {
		if name == "code" {
			return "/usr/bin/code", nil
		}
		return "", errors.New("not found")
	}

	// Failed launch does not mark the trust notice as seen.
	_, err := OpenSessionInEditor(context.Background(), host, sess, OpenEditorOptions{
		LookPath: look,
		Launch:   func(context.Context, string, []string) error { return errors.New("boom") },
	})
	if err == nil {
		t.Fatal("expected launch failure")
	}
	if !ShouldShowEditorNotice() {
		t.Fatal("failed launch marked trust notice as seen")
	}

	var gotBin string
	var gotArgs []string
	launcher := func(_ context.Context, bin string, args []string) error {
		gotBin = bin
		gotArgs = append([]string(nil), args...)
		return nil
	}

	// First successful launch returns the trust notice and records the marker.
	res1, err := OpenSessionInEditor(context.Background(), host, sess, OpenEditorOptions{
		LookPath: look,
		Launch:   launcher,
	})
	if err != nil {
		t.Fatalf("first OpenSessionInEditor: %v", err)
	}
	if res1.Notice != sshconfig.TrustNotice {
		t.Errorf("first Notice = %q, want TrustNotice", res1.Notice)
	}
	if gotBin != "/usr/bin/code" || !slices.Equal(gotArgs, []string{"--remote", "ssh-remote+abcd2345.my-vps." + brand.Name, "/home/dev/src/app"}) {
		t.Errorf("launched (%q, %v)", gotBin, gotArgs)
	}
	info, err := os.Stat(EditorNoticePath())
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("notice marker stat = (%v, %v), want mode 0600", info, err)
	}

	// Second launch omits the notice.
	res2, err := OpenSessionInEditor(context.Background(), host, sess, OpenEditorOptions{
		LookPath: look,
		Launch:   launcher,
	})
	if err != nil {
		t.Fatalf("second OpenSessionInEditor: %v", err)
	}
	if res2.Notice != "" {
		t.Errorf("second Notice = %q, want empty", res2.Notice)
	}
}

func TestLaunchEditorHonoursWaitDelayAndCapsOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	origDelay := editorWaitDelay
	editorWaitDelay = 80 * time.Millisecond
	t.Cleanup(func() { editorWaitDelay = origDelay })

	// 1. Launcher exits 0 while background GUI child retains stdout pipe: must not hang.
	start := time.Now()
	if err := LaunchEditor(context.Background(), "/bin/sh", []string{"-c", "(sleep 2) & echo launched"}); err != nil {
		t.Fatalf("LaunchEditor detached child: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("LaunchEditor blocked %s waiting for detached child pipe", elapsed)
	}

	// 2. Launcher hangs past ctx timeout with child holding pipe: returns error promptly.
	cctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start = time.Now()
	err := LaunchEditor(cctx, "/bin/sh", []string{"-c", "(sleep 2) & sleep 2"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "editor_failed" {
		t.Fatalf("LaunchEditor timed-out launcher = %v, want editor_failed", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("LaunchEditor hung %s past timeout and WaitDelay", elapsed)
	}

	// 3. Noisy failing launcher output is capped at maxEditorOutputBytes.
	err = LaunchEditor(context.Background(), "/bin/sh", []string{"-c", "dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\\0' 'A'; exit 1"})
	if !errors.As(err, &ue) || ue.Code != "editor_failed" {
		t.Fatalf("LaunchEditor noisy failure = %v, want editor_failed", err)
	}
	if len(ue.Msg) > maxEditorOutputBytes+128 {
		t.Fatalf("error message length %d exceeds capped output budget", len(ue.Msg))
	}

	// 4. Caller cancellation preserves context.Canceled instead of editor_failed.
	cancelCtx, cancelEditor := context.WithCancel(context.Background())
	cancelEditor()
	if err := LaunchEditor(cancelCtx, "/bin/sh", []string{"-c", "sleep 2"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled LaunchEditor = %v, want context.Canceled", err)
	}
}
