package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestLsRememberListsUsesInvocationStore(t *testing.T) {
	_ = newTestHost(t)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	defStore := client.DefaultStore()

	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	h, err := client.FindHost("box")
	if err != nil {
		t.Fatal(err)
	}
	h.Name = "isobox"
	if err := isoStore.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(defStore.StateDir())

	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"ls", "isobox"})
	ctx := withIO(withApp(client.WithStore(context.Background(), isoStore), a), ios)
	if _, err := root.ExecuteContextC(ctx); err != nil {
		t.Fatalf("ls isobox: %v (err=%q)", err, errOut.String())
	}
	if _, ok := isoStore.LoadSessionCache().Sessions["isobox"]; !ok {
		t.Fatalf("expected isobox cached in isolated Store (%s)", isoStore.StateDir())
	}
	if _, ok := defStore.LoadSessionCache().Sessions["isobox"]; ok {
		t.Fatalf("isolated ls unexpectedly wrote to DefaultStore (%s)", defStore.StateDir())
	}
}

func TestLsNoColorOnTTYAndColorOutEnabled(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	outTTY := true
	iosColor := &IOStreams{Out: &bytes.Buffer{}, OutTTY: &outTTY}
	if !iosColor.ColorOutEnabled() {
		t.Fatal("ColorOutEnabled() = false on TTY with NO_COLOR unset, want true")
	}
	iosNoColor := &IOStreams{Out: &bytes.Buffer{}, OutTTY: &outTTY, NoColor: true}
	if iosNoColor.ColorOutEnabled() {
		t.Fatal("ColorOutEnabled() = true when NoColor=true, want false")
	}

	_ = newTestHost(t)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	origList := listSessions
	t.Cleanup(func() { listSessions = origList })
	listSessions = func(context.Context, *client.Conn) ([]client.Session, error) {
		return []client.Session{{
			ID:        "k2m4",
			Name:      "app",
			Agent:     "claude",
			State:     api.StateWorking,
			Alive:     true,
			Cwd:       "/work",
			DecoyUsed: true,
		}}, nil
	}

	var plainOut, plainErr bytes.Buffer
	code := MainWithIO([]string{"ls", "--no-color"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &plainOut,
		ErrOut: &plainErr,
		OutTTY: &outTTY,
	})
	if code != 0 {
		t.Fatalf("ls --no-color: code=%d err=%q", code, plainErr.String())
	}
	if strings.Contains(plainOut.String(), "\x1b") {
		t.Fatalf("ls --no-color on TTY emitted ANSI escapes: %q", plainOut.String())
	}
	if os.Getenv("NO_COLOR") != "" {
		t.Fatalf("ls --no-color mutated process NO_COLOR to %q", os.Getenv("NO_COLOR"))
	}

	var colorOut, colorErr bytes.Buffer
	code = MainWithIO([]string{"ls"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &colorOut,
		ErrOut: &colorErr,
		OutTTY: &outTTY,
	})
	if code != 0 {
		t.Fatalf("ls on TTY: code=%d err=%q", code, colorErr.String())
	}
	if !strings.Contains(colorOut.String(), "\x1b[") {
		t.Fatalf("ls on colour TTY omitted ANSI styling for exposed badge: %q", colorOut.String())
	}
}

func TestAgeClampsFutureTimestamps(t *testing.T) {
	if got := age(time.Now().Add(time.Hour)); got != "0s" {
		t.Fatalf("age(future) = %q, want \"0s\"", got)
	}
}

func TestLsCancelledContextAndGroupSessionsForLS(t *testing.T) {
	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	if err := isoStore.SaveHosts(context.Background(), []client.Host{{Name: "slow-box", SSH: "127.0.0.1:1"}}); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()

	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"ls"})
	ctx := withIO(withApp(client.WithStore(cctx, isoStore), a), ios)
	_, err := root.ExecuteContextC(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ls on cancelled ctx = %v, want context.Canceled", err)
	}
	if out.Len() != 0 {
		t.Fatalf("ls on cancelled ctx wrote stdout: %q", out.String())
	}
	if len(isoStore.LoadSessionCache().Sessions) != 0 {
		t.Fatalf("ls on cancelled ctx unexpectedly populated session cache")
	}

	// Self-loop, 2-node cycle, and depth-2 SandboxOf chain must never drop sessions.
	in := []client.Session{
		{ID: "self", Name: "self", SandboxOf: "self"},
		{ID: "cycA", Name: "cycA", SandboxOf: "cycB"},
		{ID: "cycB", Name: "cycB", SandboxOf: "cycA"},
		{ID: "root", Name: "root"},
		{ID: "mid", Name: "mid", SandboxOf: "root"},
		{ID: "leaf", Name: "leaf", SandboxOf: "mid"},
	}
	ordered, indented := groupSessionsForLS(in)
	if len(ordered) != len(in) || len(indented) != len(in) {
		t.Fatalf("groupSessionsForLS returned %d/%d items, want %d", len(ordered), len(indented), len(in))
	}
	seen := map[string]bool{}
	for _, s := range ordered {
		seen[s.ID] = true
	}
	for _, s := range in {
		if !seen[s.ID] {
			t.Errorf("groupSessionsForLS dropped session %q", s.ID)
		}
	}
}
