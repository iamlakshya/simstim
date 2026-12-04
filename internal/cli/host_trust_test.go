package cli

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/docker"
	"github.com/iamlakshya/simstim/internal/provider/e2b"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

type namedFakeProvider struct {
	name string
	caps provider.Capabilities
	m    *clienttest.Machine
}

func (p namedFakeProvider) Name() string                        { return p.name }
func (p namedFakeProvider) Capabilities() provider.Capabilities { return p.caps }

func (p namedFakeProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	return client.Host{
		Name:    req.Name,
		Machine: &client.Machine{Provider: p.name, ID: p.name + "-" + req.Name},
	}, nil
}

func (p namedFakeProvider) Open(client.Host) (client.Lifecycle, error) { return p.m, nil }

func TestDefaultTrustedByProvider(t *testing.T) {
	if !onboard.DefaultTrusted(lima.Provider{}) || !onboard.DefaultTrusted(docker.Provider{}) {
		t.Fatal("lima and docker should default to trusted")
	}
	if onboard.DefaultTrusted(e2b.Provider{}) || onboard.DefaultTrusted(namedFakeProvider{name: "other"}) {
		t.Fatal("e2b and providers without DefaultTrusted should default to untrusted")
	}

	// Passing Request.Trusted = false saves trusted=false on the very first write
	// inside onboard.Create (never transiently saving trusted=true).
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	tr := &clienttest.Transport{}
	p := namedFakeProvider{name: "lima", caps: (lima.Provider{}).Capabilities(), m: clienttest.NewMachine(client.MachineRunning, tr)}
	f := false
	h, err := onboard.Create(context.Background(), p, provider.Request{Name: "mac-no-trust", Trusted: &f})
	if err != nil {
		t.Fatalf("onboard.Create: %v", err)
	}
	if h.Trusted {
		t.Fatal("onboard.Create returned Trusted=true when Request.Trusted=false")
	}
	saved, err := client.FindHost("mac-no-trust")
	if err != nil || saved.Trusted {
		t.Fatalf("saved host = %+v (err=%v), want Trusted=false", saved, err)
	}
}

func TestHostCreateTrustedDefaultsAndOverride(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("TERM", "xterm-256color")

	tr := &clienttest.Transport{}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	orig := providers
	providers = []provider.Provider{
		namedFakeProvider{name: "lima", caps: (lima.Provider{}).Capabilities(), m: m},
		namedFakeProvider{name: "docker", caps: (docker.Provider{}).Capabilities(), m: m},
		namedFakeProvider{name: "e2b", caps: (e2b.Provider{}).Capabilities(), m: m},
	}
	for _, p := range providers {
		client.RegisterProvider(p.Name(), p.Open)
	}
	t.Cleanup(func() {
		providers = orig
		for _, p := range orig {
			client.RegisterProvider(p.Name(), p.Open)
		}
	})

	cases := []struct {
		args        []string
		hostName    string
		wantTrusted bool
	}{
		{[]string{"host", "create", "lima", "vm-def"}, "vm-def", true},
		{[]string{"host", "create", "lima", "vm-untrusted", "--trusted=false"}, "vm-untrusted", false},
		{[]string{"host", "create", "docker", "dk-def"}, "dk-def", true},
		{[]string{"host", "create", "e2b", "cloud-def"}, "cloud-def", false},
		{[]string{"host", "create", "e2b", "cloud-tr", "--trusted"}, "cloud-tr", true},
	}
	for _, tc := range cases {
		if _, _, err := runApart(t, tc.args...); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		h, err := client.FindHost(tc.hostName)
		if err != nil {
			t.Fatalf("FindHost(%s): %v", tc.hostName, err)
		}
		if h.Trusted != tc.wantTrusted {
			t.Errorf("%v: Trusted = %v, want %v", tc.args, h.Trusted, tc.wantTrusted)
		}
	}
}

func TestHostAddLocalDefaultTrustedAndOverride(t *testing.T) {
	m, _ := withFake(t, nil)
	cp := &captureLocalProvider{m: m}

	origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
	t.Cleanup(func() {
		checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
	})
	checkLocalMac = func(context.Context) error { return nil }
	localMacSizing = func(context.Context) (int, int, error) { return 4, 6, nil }
	ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/limactl", nil }
	localMacProvider = func() provider.Provider { return cp }

	// Default host add --local marks the Mac VM trusted without needing --trusted.
	_ = okSaid(t, "host", "add", "--local", "mac-def", "--yes")
	h, err := client.FindHost("mac-def")
	if err != nil || !h.Trusted {
		t.Fatalf("host add --local default Trusted = %v (err=%v), want true", h.Trusted, err)
	}

	// Explicit --trusted=false overrides the default.
	_ = okSaid(t, "host", "add", "--local", "mac-untrusted", "--trusted=false", "--yes")
	h2, err := client.FindHost("mac-untrusted")
	if err != nil || h2.Trusted {
		t.Fatalf("host add --local --trusted=false Trusted = %v (err=%v), want false", h2.Trusted, err)
	}
}

func TestHostLsShowsTrust(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx := context.Background()
	if err := client.SaveHost(ctx, client.Host{Name: "mine", SSH: "me@mine.example", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if err := client.SaveHost(ctx, client.Host{Name: "shared", SSH: "me@shared.example", Trusted: false}); err != nil {
		t.Fatal(err)
	}
	out := ok(t, "host", "ls")
	wantMine := fmt.Sprintf("%-16s %-24s %s\n", "mine", "me@mine.example", "trusted")
	wantShared := fmt.Sprintf("%-16s %-24s %s\n", "shared", "me@shared.example", "untrusted")
	if !strings.Contains(out, wantMine) || !strings.Contains(out, wantShared) {
		t.Errorf("host ls =\n%s\nwant lines %q and %q", out, wantMine, wantShared)
	}
}

func TestSetupAsksRootControlForNewSSHHost(t *testing.T) {
	// Setup installs the helper on the test host, whose platform is this
	// one: a build with helpers, but none for this platform, cannot.
	hb := hostbinaries.NewEmbeddedStore()
	if _, ok := hb.For(runtime.GOOS, runtime.GOARCH); hb.Embedded() && (!ok || runtime.GOOS != "linux") {
		t.Skip("this build has helpers, but none for this platform")
	}
	oldPrep := prepareSandboxBoot
	prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
		return api.PrepareResult{Level: a.Level, BootMS: 50}, nil
	}
	t.Cleanup(func() { prepareSandboxBoot = oldPrep })
	t.Run("interactive yes marks trusted", func(t *testing.T) {
		newTestHost(t)
		tr := &clienttest.Transport{}
		// Answer y to "Do you control root on this host?", y to install helper, blank for agent checklist.
		g, out, _ := testGuide(t, guideOpts{host: "my-vps", noLogin: true}, &guideLocal{}, tr, "y\ny\n\n", true)
		if err := g.run(context.Background()); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(out.String(), "Do you control root on this host? [y/N]") {
			t.Errorf("setup did not ask root-control question:\n%s", out)
		}
		h, err := client.FindHost("my-vps")
		if err != nil || !h.Trusted {
			t.Fatalf("saved host = %+v, err=%v; want Trusted=true", h, err)
		}
	})

	t.Run("interactive default enter leaves untrusted", func(t *testing.T) {
		newTestHost(t)
		tr := &clienttest.Transport{}
		// Press Enter (default no) to root-control, y to install helper, blank for agent checklist.
		g, out, _ := testGuide(t, guideOpts{host: "peer-vps", noLogin: true}, &guideLocal{}, tr, "\ny\n\n", true)
		if err := g.run(context.Background()); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(out.String(), "Do you control root on this host? [y/N]") {
			t.Errorf("setup did not ask root-control question:\n%s", out)
		}
		h, err := client.FindHost("peer-vps")
		if err != nil || h.Trusted {
			t.Fatalf("saved host = %+v, err=%v; want Trusted=false", h, err)
		}
	})

	t.Run("existing host keeps trust without re-asking", func(t *testing.T) {
		newTestHost(t)
		tr := &clienttest.Transport{}
		if err := client.SaveHost(context.Background(), client.Host{Name: "kept-vps", SSH: "kept-vps", Trusted: true}); err != nil {
			t.Fatal(err)
		}

		g, out, _ := testGuide(t, guideOpts{host: "kept-vps", noLogin: true}, &guideLocal{}, tr, "y\n\n", true)
		if err := g.run(context.Background()); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if strings.Contains(out.String(), "Do you control root on this host?") {
			t.Errorf("setup re-asked root-control question for existing host:\n%s", out)
		}
		h, err := client.FindHost("kept-vps")
		if err != nil || !h.Trusted {
			t.Fatalf("saved host = %+v, err=%v; want Trusted=true preserved", h, err)
		}
	})

	t.Run("non-interactive --trusted sets trusted without asking", func(t *testing.T) {
		newTestHost(t)
		tr := &clienttest.Transport{}
		o := guideOpts{host: "script-vps", yes: true, noLogin: true, trusted: true, trustedSet: true}
		g, out, _ := testGuide(t, o, &guideLocal{}, tr, "", false)
		if err := g.run(context.Background()); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if strings.Contains(out.String(), "Do you control root on this host?") {
			t.Errorf("non-interactive setup asked root-control question:\n%s", out)
		}
		h, err := client.FindHost("script-vps")
		if err != nil || !h.Trusted {
			t.Fatalf("saved host = %+v, err=%v; want Trusted=true", h, err)
		}
	})
}
