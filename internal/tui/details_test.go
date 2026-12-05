package tui

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
)

// The launcher's host details sheet renders from client.BuildHostDetails,
// matching the fields that `host show` prints on the same fixture (cli-spec 11.2, rule 5).
func TestDetailsSheetUsesSharedHostDetails(t *testing.T) {
	h := client.Host{
		Name:      "box",
		SSH:       "dev@box.example",
		SSHConfig: "/tmp/extra.ssh",
		Trusted:   true,
	}
	info := client.HostInfo{
		Distro:        "Debian GNU/Linux 13",
		OS:            "linux",
		Arch:          "amd64",
		CPUs:          4,
		MemTotal:      8 << 30,
		DiskFree:      20 << 30,
		MemoryMax:     6 << 30,
		Version:       "0.2.0-deadbeef",
		Agents:        map[string]string{"claude": "/usr/local/bin/claude", "shell": "/bin/sh"},
		AgentVersions: map[string]string{"claude": "2.1.3"},
	}
	sessions := []client.Session{{ID: "abcd2345", Name: "one"}, {ID: "bcde3456", Name: "two"}}
	det := client.BuildHostDetails(h, &info, len(sessions))

	be := newFakeBackend()
	be.hosts = []client.Host{h}
	be.state["box"] = &fakeHost{info: info, sessions: sessions}
	hs := newHarness(t, be, 120, 40)

	sheetText := ansi.Strip((&details{host: "box"}).view(hs.m))
	for _, want := range []string{det.Target, "Trusted", "yes", det.System, det.Helper, "claude 2.1.3", det.Limits} {
		if !strings.Contains(sheetText, want) {
			t.Errorf("launcher details sheet lacks shared value %q:\n%s", want, sheetText)
		}
	}
	hostsText := ansi.Strip(hs.m.hostDetail(hs.m.hostByName("box"), 120))
	if !strings.Contains(hostsText, "trusted") {
		t.Errorf("launcher host detail lacks trust status: %q", hostsText)
	}
}

func TestHostDetailAndSheetShowRoute(t *testing.T) {
	for _, route := range []string{"direct", "jump via jump-box", "proxy command", "tailnet"} {
		t.Run(route, func(t *testing.T) {
			h := client.Host{Name: "box", SSH: "box", Trusted: true}
			info := client.HostInfo{
				Distro: "Debian GNU/Linux 13",
				OS:     "linux",
				Arch:   "amd64",
				CPUs:   4,
				Route:  route,
			}
			be := newFakeBackend()
			be.hosts = []client.Host{h}
			be.state["box"] = &fakeHost{info: info}
			hs := newHarness(t, be, 120, 40)

			hostsLine := ansi.Strip(hs.m.hostDetail(hs.m.hostByName("box"), 120))
			if !strings.Contains(hostsLine, route) {
				t.Errorf("hostDetail(%q) = %q, want route word", route, hostsLine)
			}

			sheetText := ansi.Strip((&details{host: "box"}).view(hs.m))
			if !strings.Contains(sheetText, "("+route+")") {
				t.Errorf("details sheet for %q missing route:\n%s", route, sheetText)
			}

			// routeMsg updates the host's route via Model.Update even before doctor completes.
			hc := hs.m.hostByName("box")
			hc.info = nil
			hs.m.Update(routeMsg{name: "box", gen: hc.gen, route: route})
			offlineLine := ansi.Strip(hs.m.hostDetail(hc, 120))
			if !strings.Contains(offlineLine, route) {
				t.Errorf("offline hostDetail(%q) = %q, want route word", route, offlineLine)
			}
		})
	}
}

type routeFakeBackend struct {
	*fakeBackend
	routes map[string]string
}

func (b *routeFakeBackend) HostRoute(_ context.Context, h client.Host) string {
	return b.routes[h.Name]
}

// Verify the full Bubble Tea dispatch path: a Backend implementing routeResolver
// produces routeMsg during Init/dial, Model.Update routes it to onConn, and both
// the host detail line and host details sheet display the resolved route even
// when doctor leaves HostInfo.Route empty.
func TestRouteResolverEndToEndThroughUpdate(t *testing.T) {
	base := newFakeBackend()
	h := client.Host{Name: "natbox", SSH: "natbox", Trusted: true}
	base.hosts = []client.Host{h}
	base.state["natbox"] = &fakeHost{
		info: client.HostInfo{
			Distro: "Debian GNU/Linux 13",
			OS:     "linux",
			Arch:   "amd64",
			CPUs:   4,
			// Intentionally empty Route: the remote helper's doctor RPC does not set it.
		},
	}
	be := &routeFakeBackend{
		fakeBackend: base,
		routes:      map[string]string{"natbox": "jump via jump-box"},
	}

	hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 120, Height: 40})
	hs.do(m.Init())

	hc := hs.m.hostByName("natbox")
	if hc == nil || hc.route != "jump via jump-box" {
		t.Fatalf("resolved route on hostConn = %+v, want %q", hc, "jump via jump-box")
	}
	hostsLine := ansi.Strip(hs.m.hostDetail(hc, 120))
	if !strings.Contains(hostsLine, "jump via jump-box") {
		t.Errorf("hostDetail missing resolved route: %q", hostsLine)
	}
	sheetText := ansi.Strip((&details{host: "natbox"}).view(hs.m))
	if !strings.Contains(sheetText, "(jump via jump-box)") {
		t.Errorf("details sheet missing resolved route:\n%s", sheetText)
	}
}

func TestWizardRootControlField(t *testing.T) {
	be := newFakeBackend()
	hs := newHarness(t, be, 80, 24)
	w := newWizard()
	w.in[0].set("dev@box.example")
	w.follow()
	hs.m.modal = w

	before := ansi.Strip(w.view(hs.m))
	if !strings.Contains(before, "Do you control root on this host?") || !strings.Contains(before, "no (untrusted)") {
		t.Fatalf("wizard initial view lacks root-control prompt:\n%s", before)
	}

	// Tab through Name (1), SSH config (2), Control root (3), then toggle with space.
	for range 3 {
		w.key(hs.m, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	if w.field != 3 {
		t.Fatalf("field = %d, want 3", w.field)
	}
	w.key(hs.m, tea.KeyPressMsg{Code: tea.KeySpace})
	if !w.trusted {
		t.Fatal("space on field 3 did not toggle trusted=true")
	}
	after := ansi.Strip(w.view(hs.m))
	if !strings.Contains(after, "yes (trusted)") {
		t.Fatalf("wizard toggled view lacks yes (trusted):\n%s", after)
	}

	// Submitting copies w.trusted onto w.host.
	w.key(hs.m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if !w.host.Trusted || w.host.Name != "box.example" {
		t.Fatalf("submitted host = %+v, want Trusted=true", w.host)
	}
}

func TestSessionDetailAndPeekShowMemoryAndCPU(t *testing.T) {
	cpu40 := 40.0
	live := client.Session{
		ID:            "abcd2345",
		Name:          "api",
		Agent:         "claude",
		Cwd:           "/home/dev/src/app",
		State:         "working",
		Alive:         true,
		MemoryCurrent: 2254857830,
		MemoryMax:     3113851290,
		CPUPercent:    &cpu40,
	}
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	be.state["box"] = &fakeHost{
		info:     client.HostInfo{OS: "linux", Arch: "amd64"},
		sessions: []client.Session{live},
	}
	hs := newHarness(t, be, 120, 40)
	hc := hs.m.hostByName("box")

	line := ansi.Strip(hs.m.sessionDetail(hc, live, 120, false))
	if !strings.Contains(line, "2.1 of 2.9 GiB") || !strings.Contains(line, "CPU 40%") {
		t.Errorf("sessionDetail(live) = %q, want memory and CPU 40%%", line)
	}

	hs.m.sel = sessKey{host: "box", id: "abcd2345"}
	peekText := ansi.Strip((&previewModal{}).view(hs.m))
	if !strings.Contains(peekText, "2.1 of 2.9 GiB") || !strings.Contains(peekText, "CPU 40%") {
		t.Errorf("previewModal(live) missing memory or CPU 40%%:\n%s", peekText)
	}

	// Ended session omits both live memory and CPU from detail line and peek header.
	endedSess := live
	endedSess.State = "exited"
	endedLine := ansi.Strip(hs.m.sessionDetail(hc, endedSess, 120, false))
	if strings.Contains(endedLine, "2.1 of 2.9 GiB") || strings.Contains(endedLine, "CPU 40%") {
		t.Errorf("sessionDetail(ended) should omit live memory/CPU: %q", endedLine)
	}
}

func TestSavedImageMarkedMadeOnHost(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err := image.PinSaved(client.ImagesLockPath(), "devtools", digest, "box", image.LockPlatform{
		Arch:       "amd64",
		Digest:     digest,
		RootHash:   strings.Repeat("b", 64),
		DataBlocks: 64,
		RootFrom:   "box",
	}, false); err != nil {
		t.Fatalf("PinSaved: %v", err)
	}

	sess := client.Session{
		ID:    "abcd2345",
		Name:  "dev",
		Agent: "claude",
		Cwd:   "/work",
		State: "idle",
		Alive: true,
		Wall: &api.WallInfo{
			Level:       api.LevelMicroVM,
			Image:       "devtools",
			ImageDigest: digest,
		},
	}
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	be.state["box"] = &fakeHost{
		info:     client.HostInfo{OS: "linux", Arch: "amd64"},
		sessions: []client.Session{sess},
	}
	hs := newHarness(t, be, 140, 40)
	hc := hs.m.hostByName("box")

	line := ansi.Strip(hs.m.sessionDetail(hc, sess, 140, false))
	if !strings.Contains(line, "image devtools (made on box)") {
		t.Errorf("sessionDetail missing made-on label: %q", line)
	}

	sheetText := ansi.Strip((&details{host: "box"}).view(hs.m))
	if !strings.Contains(sheetText, "devtools (made on box)") {
		t.Errorf("host details sheet missing saved image made-on label:\n%s", sheetText)
	}

	// Rewriting images.lock on disk must not cause View() helpers to perform
	// synchronous disk I/O until an asynchronous refresh arrives.
	if err := os.Remove(client.ImagesLockPath()); err != nil {
		t.Fatalf("Remove images.lock: %v", err)
	}
	if _, err := image.PinSaved(client.ImagesLockPath(), "devtools", digest, "other-box", image.LockPlatform{
		Arch:       "amd64",
		Digest:     digest,
		RootHash:   strings.Repeat("b", 64),
		DataBlocks: 64,
		RootFrom:   "other-box",
	}, false); err != nil {
		t.Fatalf("PinSaved overwrite: %v", err)
	}
	if line2 := ansi.Strip(hs.m.sessionDetail(hc, sess, 140, false)); !strings.Contains(line2, "image devtools (made on box)") {
		t.Errorf("sessionDetail read images.lock synchronously during render: %q", line2)
	}
	if sheet2 := ansi.Strip((&details{host: "box"}).view(hs.m)); !strings.Contains(sheet2, "devtools (made on box)") {
		t.Errorf("host details sheet read images.lock synchronously during render:\n%s", sheet2)
	}

	// Once a refresh tick runs, the cached index picks up the updated lock file.
	hs.fire(func(msg tea.Msg) bool { _, ok := msg.(refreshTickMsg); return ok })
	if line3 := ansi.Strip(hs.m.sessionDetail(hc, sess, 140, false)); !strings.Contains(line3, "image devtools (made on other-box)") {
		t.Errorf("sessionDetail did not pick up updated images.lock after refresh: %q", line3)
	}

	// Corrupt images.lock surfaces a warning toast once per error instead of disappearing silently.
	if err := os.WriteFile(client.ImagesLockPath(), []byte("[[broken\n"), 0o600); err != nil {
		t.Fatalf("write corrupt images.lock: %v", err)
	}
	hs.fire(func(msg tea.Msg) bool { _, ok := msg.(refreshTickMsg); return ok })
	if hs.m.savedImagesErr == "" {
		t.Fatal("expected savedImagesErr to record corrupt images.lock warning")
	}
	var lockToast *toast
	for i := range hs.m.toasts.shown {
		if strings.Contains(hs.m.toasts.shown[i].text, "images.lock") {
			lockToast = &hs.m.toasts.shown[i]
			break
		}
	}
	if lockToast == nil {
		t.Fatalf("toasts = %+v, want warning toast mentioning images.lock", hs.m.toasts.shown)
	}
	if !strings.Contains(lockToast.hint, "Fix or remove images.lock") {
		t.Fatalf("images.lock toast hint = %q, want actionable repair hint", lockToast.hint)
	}

	// Structured UserError hints are preserved instead of overwritten.
	_ = hs.m.onConn(savedImagesMsg{err: &client.UserError{
		Msg:  "images.lock is not readable",
		Hint: "Check permissions on images.lock.",
		Code: "bad_images_lock",
	}})
	last := hs.m.toasts.shown[len(hs.m.toasts.shown)-1]
	if !strings.Contains(last.text, "images.lock is not readable") || last.hint != "Check permissions on images.lock." {
		t.Fatalf("structured images.lock toast = %+v, want preserved message and hint", last)
	}
}
