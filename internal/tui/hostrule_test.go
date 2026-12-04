package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestNewSessionDialogPreFillsHostFromRuleAndShowsAttribution(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "mac1", SSH: "mac1", Trusted: true},
		{Name: "mac2", SSH: "mac2", Trusted: true},
		{Name: "nuc", SSH: "nuc", Trusted: true},
	}
	be.defaultHost = "nuc"
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Repos = map[string]client.PolicyLayer{
		"github.com/acme/*": {
			Sandbox: client.PolicySandbox{Host: []any{"mac1", "mac2"}},
		},
	}
	be.customSettings = &s
	for _, h := range be.hosts {
		be.state[h.Name] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
	}

	hs := newHarness(t, be, 120, 40)
	hs.m.screen, hs.m.cur = scrSessions, ""
	hs.m.repoOrigin = "github.com/acme/api"
	hs.m.openNewSession()

	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("modal = %T, want *newSession", hs.m.modal)
	}
	if d.host != "mac1" {
		t.Fatalf("pre-filled host = %q, want mac1", d.host)
	}
	if d.hostReason != "from the rule for github.com/acme/*" {
		t.Fatalf("hostReason = %q", d.hostReason)
	}
	rendered := ansi.Strip(d.view(hs.m))
	if !strings.Contains(rendered, "mac1, from the rule for github.com/acme/*") {
		t.Fatalf("dialog view missing rule attribution:\n%s", rendered)
	}

	// Changing the host row manually clears the rule attribution.
	d.field = 6
	d.hostKey(hs.m, "right")
	if d.host == "mac1" || d.hostReason != "" {
		t.Fatalf("after manual switch: host=%q reason=%q", d.host, d.hostReason)
	}
}

func TestHostDetailAndSheetShowLabels(t *testing.T) {
	h := client.Host{
		Name:    "mac1",
		SSH:     "dev@mac1.example",
		Trusted: true,
		Labels:  map[string]string{"location": "annex", "team": "core"},
	}
	be := newFakeBackend()
	be.hosts = []client.Host{h}
	be.state["mac1"] = &fakeHost{info: client.HostInfo{Distro: "Debian 13", CPUs: 4}}
	hs := newHarness(t, be, 140, 40)

	detailLine := ansi.Strip(hs.m.hostDetail(hs.m.hostByName("mac1"), 140))
	if !strings.Contains(detailLine, "location=annex, team=core") {
		t.Fatalf("hostDetail missing labels: %q", detailLine)
	}
	sheetText := ansi.Strip((&details{host: "mac1"}).view(hs.m))
	if !strings.Contains(sheetText, "Labels") || !strings.Contains(sheetText, "location=annex, team=core") {
		t.Fatalf("details sheet missing labels:\n%s", sheetText)
	}
}

type fakeRepoOriginBackend struct {
	*fakeBackend
	mu     sync.Mutex
	origin string
	err    error
}

func (b *fakeRepoOriginBackend) RepoOrigin(context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.origin, b.err
}

func TestRepoOriginErrorBlocksImplicitHostSelectionUntilResolved(t *testing.T) {
	base := newFakeBackend()
	base.hosts = []client.Host{
		{Name: "mac1", SSH: "mac1", Trusted: true},
		{Name: "nuc", SSH: "nuc", Trusted: true},
	}
	base.defaultHost = "nuc"
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Repos = map[string]client.PolicyLayer{
		"github.com/acme/*": {
			Sandbox: client.PolicySandbox{Host: []any{"mac1"}},
		},
	}
	base.customSettings = &s
	for _, h := range base.hosts {
		base.state[h.Name] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
	}

	inspectErr := &client.UserError{
		Msg:  "could not inspect git origin in .: corrupt HEAD",
		Hint: "Check the repository with git status.",
		Code: "repo_inspect_failed",
	}
	be := &fakeRepoOriginBackend{fakeBackend: base, err: inspectErr}

	hs := newHarness(t, base, 120, 40)
	hs.m.be = be
	hs.do(hs.m.loadRepoOrigin())
	if hs.m.repoOriginErr == nil {
		t.Fatal("expected repoOriginErr after RepoOrigin failure during Init")
	}
	var sawWarn bool
	for _, ts := range hs.m.toasts.shown {
		if ts.kind == toastWarning && strings.Contains(ts.text, "corrupt HEAD") && strings.Contains(ts.hint, "git status") {
			sawWarn = true
			break
		}
	}
	if !sawWarn {
		t.Fatalf("toasts = %+v, want warning toast surfacing repo inspection error and hint", hs.m.toasts.shown)
	}

	// On all-sessions view with no selected session, implicit host selection is
	// blocked rather than falling back to defaultHost "nuc".
	hs.m.screen, hs.m.cur = scrSessions, ""
	if h, auto := hs.m.newSessionTarget(); h != nil || auto {
		t.Fatalf("newSessionTarget() = (%v, %v), want (nil, false) while repoOriginErr is set", h, auto)
	}
	if got := newSessionReason(hs.m); !strings.Contains(got, "could not inspect repository") {
		t.Fatalf("newSessionReason = %q, want repository error reason", got)
	}
	if got := newSessionFormReason(hs.m); !strings.Contains(got, "could not inspect repository") {
		t.Fatalf("newSessionFormReason = %q, want repository error reason", got)
	}
	hs.do(hs.m.openNewSession())
	if hs.m.modal != nil || hs.m.screen != scrHosts {
		t.Fatalf("openNewSession() under repoOriginErr: modal=%T screen=%v, want nil on scrHosts", hs.m.modal, hs.m.screen)
	}
	hs.m.screen, hs.m.cur = scrSessions, ""
	hs.do(hs.m.openQuickStart())
	if hs.m.prompt != nil || hs.m.modal != nil || hs.m.screen != scrHosts {
		t.Fatalf("openQuickStart() under repoOriginErr: prompt=%v modal=%T screen=%v", hs.m.prompt, hs.m.modal, hs.m.screen)
	}

	// Explicit host selection (entering a host) still works while repoOriginErr is set.
	hs.m.screen, hs.m.cur = scrSessions, "nuc"
	hs.m.openNewSession()
	d, ok := hs.m.modal.(*newSession)
	if !ok || d.host != "nuc" {
		t.Fatalf("explicit host openNewSession() = %T (%+v), want *newSession for nuc", hs.m.modal, hs.m.modal)
	}
	hs.m.modal = nil

	// Pending repo inspection also blocks implicit fallback when repo host rules exist.
	hs.m.screen, hs.m.cur = scrSessions, ""
	hs.m.repoOriginErr = nil
	hs.m.repoOriginPending = true
	if h, auto := hs.m.newSessionTarget(); h != nil || auto {
		t.Fatalf("newSessionTarget() while pending = (%v, %v), want (nil, false)", h, auto)
	}
	if got := newSessionReason(hs.m); !strings.Contains(got, "inspecting repository") {
		t.Fatalf("newSessionReason while pending = %q", got)
	}

	// Once repo inspection succeeds (via openNewSession retry), repoOriginErr clears
	// and the repo rule selects mac1 on the implicit all-sessions view.
	be.mu.Lock()
	be.origin, be.err = "github.com/acme/api", nil
	be.mu.Unlock()
	hs.m.repoOriginPending = false
	hs.m.repoOriginErr = inspectErr
	hs.do(hs.m.openNewSession())
	if hs.m.repoOriginErr != nil || hs.m.repoOrigin != "github.com/acme/api" {
		t.Fatalf("after recovery: origin=%q err=%v", hs.m.repoOrigin, hs.m.repoOriginErr)
	}
	hs.m.screen, hs.m.cur = scrSessions, ""
	hs.m.openNewSession()
	d, ok = hs.m.modal.(*newSession)
	if !ok || d.host != "mac1" {
		t.Fatalf("after recovery openNewSession() = %T (%+v), want *newSession for mac1", hs.m.modal, hs.m.modal)
	}

	// realBackend.RepoOrigin propagates errors from ResolveLaptopRepoOrigin instead of returning "".
	corrupt := t.TempDir()
	if err := os.WriteFile(filepath.Join(corrupt, ".git"), []byte("gitdir: ./missing-gitdir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(corrupt)
	if origin, err := (realBackend{}).RepoOrigin(context.Background()); err == nil || origin != "" {
		t.Fatalf("realBackend.RepoOrigin(corrupt repo) = (%q, %v), want empty origin and non-nil error", origin, err)
	}
}
