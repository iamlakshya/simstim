package cli

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

type captureLocalProvider struct {
	got         provider.Request
	m           *clienttest.Machine
	createCalls int
	waitReady   func(context.Context, client.Host) (client.Host, error)
}

func (p *captureLocalProvider) Name() string { return "fake" }

func (p *captureLocalProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	p.createCalls++
	p.got = req
	id := provider.MachineName(req.Name)
	return client.Host{
		Name: req.Name,
		SSH:  "lima-" + id,
		Machine: &client.Machine{
			Provider:  "fake",
			ID:        id,
			IdleStop:  req.IdleStop,
			Autostart: req.Autostart,
		},
	}, nil
}

func (p *captureLocalProvider) Open(client.Host) (client.Lifecycle, error) { return p.m, nil }

func (p *captureLocalProvider) WaitReady(ctx context.Context, h client.Host) (client.Host, error) {
	if p.waitReady != nil {
		return p.waitReady(ctx, h)
	}
	return h, nil
}

type failingTransport struct {
	client.Transport
	runErr error
}

func (f *failingTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	if f.runErr != nil {
		return nil, f.runErr
	}
	return f.Transport.Run(ctx, remote, stdin)
}

func TestHostAddLocalValidation(t *testing.T) {
	newTestHost(t)

	// Missing host name without --local -> exit 2.
	if got, code := lineErr(t, "host", "add"); code != 2 || !strings.Contains(got, "needs a host name") {
		t.Fatalf("host add (0 args) = %d: %q", code, got)
	}
	// --local flags without --local -> exit 2.
	for _, flag := range []string{"--cpus=4", "--memory=6", "--disk=50", "--autostart=login", "--idle-stop=never"} {
		if got, code := lineErr(t, "host", "add", "my-vps", flag); code != 2 || !strings.Contains(got, "needs --local") {
			t.Errorf("host add my-vps %s = %d: %q", flag, code, got)
		}
	}
	// Conflicting flags with --local -> exit 2.
	for _, args := range [][]string{
		{"host", "add", "--local", "--ssh-config", "/tmp/c"},
		{"host", "add", "--local", "--host-key", "SHA256:test"},
		{"host", "add", "--local", "--provider-script", "/tmp/p"},
		{"host", "add", "--local", "--wake"},
		{"host", "add", "--local", "mac", "user@host"},
	} {
		if _, code := lineErr(t, args...); code != 2 {
			t.Errorf("%v exited %d, want 2", args, code)
		}
	}

	origCheck := checkLocalMac
	t.Cleanup(func() { checkLocalMac = origCheck })
	checkLocalMac = func(context.Context) error { return nil }
	if got, code := lineErr(t, "host", "add", "--local", "--autostart", "bogus"); code != 2 || !strings.Contains(got, "not an autostart mode") {
		t.Fatalf("bad --autostart = %d: %q", code, got)
	}
}

func TestHostAddLocalCreatesAndConnects(t *testing.T) {
	m, tr := withFake(t, nil)
	tr.Features = []string{"sandbox"}
	tr.Answers = map[string]any{
		"sandbox.probe": api.CapProbe{
			OS:           "linux",
			Arch:         "arm64",
			Kernel:       "6.12.0",
			Bwrap:        true,
			BwrapVersion: "0.11.0",
			LandlockABI:  4,
			Seccomp:      true,
			UserNS:       true,
			Walls:        []api.WallProbe{{Driver: "process", Level: "process", OK: true, Version: "0.11.0"}},
		},
	}
	cp := &captureLocalProvider{m: m}

	origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) { return 5, 8, nil }
	pinnedCalled := false
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) {
		pinnedCalled = true
		return "/fake/lima/2.3.0/bin/limactl", nil
	}
	localMacProvider = func() provider.Provider { return cp }

	out := okSaid(t, "host", "add", "--local", "--label", "place=desk", "--trusted", "--yes")
	if !pinnedCalled {
		t.Error("ensurePinnedLima was not called")
	}
	if cp.got.Name != lima.DefaultMacName || cp.got.CPUs != 5 || cp.got.Memory != 8<<30 || cp.got.Disk != lima.DefaultDiskBytes || cp.got.IdleStop != "never" || cp.got.Autostart != lima.AutostartBoot {
		t.Fatalf("provider.Request = %+v", cp.got)
	}
	if !strings.Contains(out, "Added this Mac as mac in ") {
		t.Errorf("stderr lacks completion line:\n%s", out)
	}
	h, err := client.FindHost("mac")
	if err != nil {
		t.Fatalf("FindHost(mac): %v", err)
	}
	if h.Machine == nil || h.Machine.Autostart != lima.AutostartBoot || h.Machine.IdleStop != "never" || h.Labels["place"] != "desk" || !h.Trusted {
		t.Errorf("saved host = %+v, machine = %+v", h, h.Machine)
	}
	if h.WallFloor != "process" {
		t.Errorf("saved host WallFloor = %q, want process", h.WallFloor)
	}
	if !strings.Contains(out, "Sandboxes on mac:") {
		t.Errorf("stderr lacks Sandboxes block:\n%s", out)
	}
}

func TestHostAddLocalResumesHalfDoneSetup(t *testing.T) {
	m, tr := withFake(t, nil)
	tr.Features = []string{"sandbox"}
	tr.Answers = map[string]any{
		"sandbox.probe": api.CapProbe{
			OS:           "linux",
			Arch:         "arm64",
			Kernel:       "6.12.0",
			Bwrap:        true,
			BwrapVersion: "0.11.0",
			LandlockABI:  4,
			Seccomp:      true,
			UserNS:       true,
			Walls:        []api.WallProbe{{Driver: "process", Level: "process", OK: true, Version: "0.11.0"}},
		},
	}
	waitReadyCalled := false
	cp := &captureLocalProvider{
		m: m,
		waitReady: func(_ context.Context, h client.Host) (client.Host, error) {
			waitReadyCalled = true
			h.SSHConfig = "/refreshed/lima/ssh.config"
			return h, nil
		},
	}

	origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) { return 2, 4, nil }
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/lima/2.3.0/bin/limactl", nil }
	localMacProvider = func() provider.Provider { return cp }

	// 1. First run creates the VM and saves mac in hosts.toml, then fails to reach SSH.
	ft := &failingTransport{
		Transport: tr,
		runErr:    errors.New("ssh: connect to host 127.0.0.1 port 53980: Connection refused"),
	}
	m.T = ft
	gotErr, code := lineErr(t, "host", "add", "mac", "--local", "--trusted=false", "--yes")
	if code == 0 {
		t.Fatal("first host add --local succeeded despite unreachable SSH")
	}
	wantHint := brand.Name + " host add mac --local, or " + brand.Name + " host rm mac --destroy"
	for _, want := range []string{"mac was created, but setting it up failed:", wantHint} {
		if !strings.Contains(gotErr, want) {
			t.Errorf("first failure missing %q:\n%s", want, gotErr)
		}
	}
	if cp.createCalls != 1 {
		t.Fatalf("createCalls = %d, want 1", cp.createCalls)
	}
	half, err := client.FindHost("mac")
	if err != nil {
		t.Fatalf("FindHost(mac) after half-done setup: %v", err)
	}
	if half.WallFloor != "" || half.Prepared != nil || half.Trusted {
		t.Fatalf("half-done saved host = %+v, want empty floor/Prepared and Trusted=false", half)
	}

	// 2. Re-running the hinted command wakes a stopped VM, waits for SSH, skips Create,
	// preserves Trusted=false, and finishes setup cleanly.
	ft.runErr = nil
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	out := okSaid(t, "host", "add", "mac", "--local", "--label", "place=desk", "--yes")
	if cp.createCalls != 1 {
		t.Fatalf("resume called Create again (createCalls=%d)", cp.createCalls)
	}
	if !waitReadyCalled {
		t.Error("resume did not call WaitReady on provider")
	}
	if !slices.Contains(m.Calls(), "start") {
		t.Errorf("resume did not start stopped VM (calls=%v)", m.Calls())
	}
	if !strings.Contains(out, "Resuming setup for mac") || !strings.Contains(out, "Added this Mac as mac in ") {
		t.Errorf("resume output unexpected:\n%s", out)
	}
	done, err := client.FindHost("mac")
	if err != nil {
		t.Fatalf("FindHost(mac) after resume: %v", err)
	}
	if done.WallFloor != "process" || done.Prepared == nil || done.Trusted || done.Labels["place"] != "desk" || done.SSHConfig != "/refreshed/lima/ssh.config" {
		t.Errorf("resumed host = %+v", done)
	}

	// 3. Conflicting non-local host still fails with host_exists and a --local hint.
	if err := client.SaveHost(context.Background(), client.Host{Name: "plainbox", SSH: "me@plainbox.example"}); err != nil {
		t.Fatal(err)
	}
	gotExist, code := lineErr(t, "host", "add", "plainbox", "--local", "--yes")
	if code == 0 || !strings.Contains(gotExist, "there is already a host called plainbox") || !strings.Contains(gotExist, brand.Name+" host add --local <another-name>") {
		t.Fatalf("existing SSH host = (%d, %q)", code, gotExist)
	}

	// 4. Saved local host whose VM was deleted reports machine_missing with recovery hint.
	goneM := clienttest.NewMachine(client.MachineMissing, tr)
	cp.m = goneM
	goneID := provider.MachineName("gone")
	if err := client.SaveHost(context.Background(), client.Host{
		Name:    "gone",
		SSH:     "lima-" + goneID,
		Machine: &client.Machine{Provider: "fake", ID: goneID, IdleStop: "never"},
	}); err != nil {
		t.Fatal(err)
	}
	gotGone, code := lineErr(t, "host", "add", "gone", "--local", "--yes")
	if code == 0 || !strings.Contains(gotGone, "machine "+goneID+" is missing") || !strings.Contains(gotGone, brand.Name+" host rm gone") {
		t.Fatalf("missing machine = (%d, %q)", code, gotGone)
	}
}

func TestHostAddLocalRejectsLongLimaSocketPath(t *testing.T) {
	newTestHost(t)

	origCheck, origSizing, origPin := checkLocalMac, localMacSizing, ensurePinnedLima
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima = origCheck, origSizing, origPin
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) { return 2, 4, nil }
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) {
		t.Fatal("ensurePinnedLima should not be called when the Lima socket path is too long")
		return "", nil
	}

	longLimaHome := filepath.Join(t.TempDir(), strings.Repeat("a", 90))
	t.Setenv("LIMA_HOME", longLimaHome)

	got, code := lineErr(t, "host", "add", "--local")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, got)
	}
	wantSock := filepath.Join(longLimaHome, provider.MachineName("mac"), "ssh.sock.1234567890123456")
	for _, want := range []string{
		wantSock,
		"Set LIMA_HOME to a shorter folder, such as ~/.lima, and try again.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stderr missing %q:\n%s", want, got)
		}
	}
}

func TestHostAddLocalReportsMacSizingFallback(t *testing.T) {
	m, _ := withFake(t, nil)
	cp := &captureLocalProvider{m: m}

	origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) {
		return lima.DefaultCPUs, lima.DefaultMemoryGiB, errors.New("sysctl unavailable")
	}
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/limactl", nil }
	localMacProvider = func() provider.Provider { return cp }

	out := okSaid(t, "host", "add", "--local", "mac-fallback", "--yes")
	if !strings.Contains(out, "could not read this Mac's hardware (sysctl unavailable); using default") {
		t.Fatalf("stderr missing hardware fallback notice:\n%s", out)
	}
	if cp.got.CPUs != lima.DefaultCPUs || cp.got.Memory != lima.DefaultMemoryBytes {
		t.Fatalf("provider.Request = %+v, want defaults", cp.got)
	}
}

func TestHostAddLocalRejectsNonPositiveCPUs(t *testing.T) {
	origCheck, origSizing, origPin := checkLocalMac, localMacSizing, ensurePinnedLima
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima = origCheck, origSizing, origPin
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) { return 4, 8, nil }
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) {
		t.Fatal("ensurePinnedLima should not be called for invalid --cpus")
		return "", nil
	}

	for _, bad := range []string{"0", "-2"} {
		got, code := lineErr(t, "host", "add", "--local", "--cpus", bad)
		if code != 2 || !strings.Contains(got, "is not a positive whole number") {
			t.Fatalf("host add --local --cpus %s: code=%d out=%q, want exit 2 bad_value", bad, code, got)
		}
	}
}
