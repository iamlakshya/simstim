package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestFeatureChecksEmitConsistentUpgradeHint(t *testing.T) {
	conn := dialStubBridgeConn(t, "box", nil, func(req proto.Request) (any, *proto.Error) {
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	wantHint := brand.Name + " host upgrade box"
	cases := []struct {
		name string
		code string
		call func() error
	}{
		{"StartDeferred", "helper_old", func() error { _, err := conn.StartDeferred(t.Context(), api.SessionStartArgs{ID: "s1"}); return err }},
		{"ApplyCopyIn", "helper_old", func() error { return conn.ApplyCopyIn(t.Context(), api.CopyApplyArgs{ID: "s1"}) }},
		{"RefreshMirror", "helper_old", func() error { return conn.RefreshMirror(t.Context(), api.MirrorRefreshArgs{ID: "s1"}) }},
		{"needMakeFolder", "helper_old", func() error { return conn.needMakeFolder(NewArgs{MakeFolder: true}) }},
		{"Drain", "helper_old", func() error { _, err := conn.Drain(t.Context(), true, "maint"); return err }},
		{"CapProbe", "wall_helper_old", func() error { _, err := conn.CapProbe(t.Context(), ""); return err }},
		{"Prepare", "wall_helper_old", func() error { _, err := conn.Prepare(t.Context(), api.PrepareArgs{}); return err }},
		{"Purge", "wall_helper_old", func() error { _, err := conn.Purge(t.Context(), api.PurgeArgs{}); return err }},
		{"Images", "wall_helper_old", func() error { _, err := conn.Images(t.Context()); return err }},
		{"SaveImage", "wall_helper_old", func() error { _, err := conn.SaveImage(t.Context(), api.ImageSaveArgs{}); return err }},
		{"SessionLogs", "helper_old", func() error { _, err := conn.SessionLogs(t.Context(), api.SessionLogsArgs{ID: "s1"}); return err }},
		{"StartMirroredSessionWith", "helper_old", func() error {
			_, err := StartMirroredSessionWith(t.Context(), conn, Host{Name: "box"}, NewArgs{}, nil, nil)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			var ue *UserError
			if !errors.As(err, &ue) {
				t.Fatalf("err = %T (%v), want *UserError", err, err)
			}
			if ue.Code != tc.code {
				t.Fatalf("Code = %q, want %q", ue.Code, tc.code)
			}
			if ue.Hint != wantHint {
				t.Fatalf("Hint = %q, want %q", ue.Hint, wantHint)
			}
		})
	}
}

func TestOutputObserverFIFOEvictionPreventsBlindSpot(t *testing.T) {
	obs := newOutputObserver("devbox")

	// Fill all 16 OSC 99 pending slots with unfinished decoy IDs.
	for i := range obsMaxOSC99IDs {
		obs.observe([]byte(fmt.Sprintf("\x1b]99;i=decoy-%d:p=title:d=0;benign\x07", i)))
	}
	// A 17th multi-part spoofed notification must evict decoy-0 and still be detected.
	part1 := brand.DisplayName + " · "
	part2 := "devbox"
	obs.observe([]byte("\x1b]99;i=real-spoof:p=title:d=0;" + part1 + "\x07"))
	obs.observe([]byte("\x1b]99;i=real-spoof:p=title:d=1;" + part2 + "\x07"))
	if got := obs.result().SpoofedNotifications; got != 1 {
		t.Fatalf("SpoofedNotifications = %d, want 1 after FIFO eviction", got)
	}
	if len(obs.osc99Titles) > obsMaxOSC99IDs {
		t.Fatalf("osc99Titles len = %d, exceeds cap %d", len(obs.osc99Titles), obsMaxOSC99IDs)
	}

	// Fill all 64 Kitty 5113 active IDs without closing them.
	for i := range obsMax5113IDs {
		obs.observe([]byte(fmt.Sprintf("\x1b]5113;ac=send;id=open-%d\x07", i)))
	}
	before := obs.result().KittyFileTransfers
	// A 65th transfer arriving in multiple data chunks must be tracked via FIFO eviction and counted once.
	obs.observe([]byte("\x1b]5113;ac=data;id=xfer-65;d=chunk1\x07"))
	obs.observe([]byte("\x1b]5113;ac=data;id=xfer-65;d=chunk2\x07"))
	obs.observe([]byte("\x1b]5113;ac=data;id=xfer-65;d=chunk3\x07"))
	obs.observe([]byte("\x1b]5113;ac=finish;id=xfer-65\x07"))
	if got := obs.result().KittyFileTransfers - before; got != 1 {
		t.Fatalf("65th multi-chunk Kitty 5113 transfer counted %d times, want 1", got)
	}
	if len(obs.kitty5113IDs) > obsMax5113IDs {
		t.Fatalf("kitty5113IDs len = %d, exceeds cap %d", len(obs.kitty5113IDs), obsMax5113IDs)
	}
}

func TestEnvDrivenSessionArgsAndNotifyServiceStoreIsolation(t *testing.T) {
	a := SessionArgsFromEnv(NewArgs{}, 120, 40, Settings{}, func(k string) string {
		switch k {
		case "TERM":
			return "xterm-kitty"
		case "COLORTERM":
			return "truecolor"
		case "TERM_PROGRAM":
			return "kitty"
		case "TERM_PROGRAM_VERSION":
			return "1.0"
		default:
			return ""
		}
	})
	if a.Term != "xterm-kitty" || a.ColorTerm != "truecolor" || a.TermProgram != "kitty" || a.TermProgramVersion != "1.0" || a.Cols != 120 || a.Rows != 40 {
		t.Fatalf("unexpected SessionArgsFromEnv result: %+v", a)
	}

	root := t.TempDir()
	xdgCfg := filepath.Join(root, "xdg-cfg")
	st := NewStore(Roots{
		HomeDir:  root,
		StateDir: filepath.Join(root, "state"),
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "XDG_CONFIG_HOME":
				return xdgCfg, true
			case "PATH":
				return "/custom/bin:/usr/bin", true
			default:
				return "", false
			}
		},
	})
	unitPath, err := NotifyServicePath(NotifyServiceConfig{Store: st, GOOS: "linux"})
	if err != nil {
		t.Fatalf("NotifyServicePath: %v", err)
	}
	wantUnit := filepath.Join(xdgCfg, "systemd", "user", NotifyServiceLabel("linux"))
	if unitPath != wantUnit {
		t.Fatalf("NotifyServicePath = %q, want %q", unitPath, wantUnit)
	}
	plist, err := RenderLaunchdPlist(NotifyServiceConfig{Store: st, ExePath: "/bin/tool"})
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}
	if !strings.Contains(string(plist), "/custom/bin:/usr/bin") || !strings.Contains(string(plist), filepath.Join(root, "state", "notify.log")) {
		t.Fatalf("plist did not use Store PATH/StateDir:\n%s", plist)
	}

	// Installing launchd service with empty StateDir must create st.StateDir(), not default StateDir().
	defaultState := filepath.Join(t.TempDir(), "default-state")
	t.Setenv("XDG_STATE_HOME", defaultState)
	res, err := InstallNotifyService(t.Context(), NotifyServiceConfig{
		Store:   st,
		GOOS:    "darwin",
		UID:     501,
		ExePath: "/bin/tool",
		Run:     func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
	})
	if err != nil {
		t.Fatalf("InstallNotifyService(darwin): %v", err)
	}
	if info, err := os.Stat(st.StateDir()); err != nil || !info.IsDir() {
		t.Fatalf("expected Store StateDir %q to be created, stat err=%v", st.StateDir(), err)
	}
	if _, err := os.Stat(filepath.Join(defaultState, brand.Name)); !os.IsNotExist(err) {
		t.Fatalf("InstallNotifyService created default state dir %q instead of Store.StateDir()", defaultState)
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("expected launchd plist at %q: %v", res.Path, err)
	}
}

type emptyHintFailTransport struct{}

func (emptyHintFailTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("unused")
}
func (emptyHintFailTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("boom")
}
func (emptyHintFailTransport) ReachHint() string { return "" }

func TestTryHintsAndImmutableLaptopHookEvents(t *testing.T) {
	u := HostUnknownRuleError("github.com/acme/*", "missing")
	wantUnknownHint := fmt.Sprintf("Run %s host ls, fix the rule, then run %s config check.", brand.Name, brand.Name)
	if u.Hint != wantUnknownHint {
		t.Fatalf("HostUnknownRuleError hint = %q, want %q", u.Hint, wantUnknownHint)
	}

	nh := NoHostError("github.com/acme/*", []HostPassOver{{Host: "a", Reason: "is away"}}, []Host{{Name: "a"}, {Name: "nuc"}})
	wantNoHostHint := brand.Name + " new nuc (picks a host yourself)"
	if nh.Hint != wantNoHostHint {
		t.Fatalf("NoHostError hint = %q, want %q", nh.Hint, wantNoHostHint)
	}

	_, err := MeasureUploadSpeed(t.Context(), emptyHintFailTransport{}, 1024)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Hint != brand.Name+" host test <host>" {
		t.Fatalf("MeasureUploadSpeed fallback err = %+v, want hint %q", err, brand.Name+" host test <host>")
	}

	// Mutating the slice returned by LaptopHookEventNames must not affect KnownLaptopHookEvent.
	evs := LaptopHookEventNames()
	if len(evs) == 0 {
		t.Fatal("LaptopHookEventNames returned empty slice")
	}
	evs[0] = "tampered"
	if KnownLaptopHookEvent("tampered") {
		t.Fatal("mutating LaptopHookEventNames corrupted KnownLaptopHookEvent")
	}
	if !KnownLaptopHookEvent(LaptopHookDetach) {
		t.Fatal("KnownLaptopHookEvent(detach) = false after mutating copy")
	}
}
