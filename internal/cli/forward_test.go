package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestRunForwardRegistersActiveForwardInContextStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake ssh script")
	}
	_ = newTestHost(t)
	defStore := client.DefaultStore()

	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})

	// Fake ssh script checks that the active forward marker exists in isoStore
	// (and NOT in DefaultStore) while runForward is running.
	binDir := t.TempDir()
	seenFile := filepath.Join(t.TempDir(), "seen.txt")
	script := "#!/bin/sh\n" +
		"case \" $* \" in *\" -G \"*) exit 0;; esac\n" +
		"ls \"" + filepath.Join(isoStore.StateDir(), "forwards") + "\" > \"" + seenFile + "\" 2>/dev/null || true\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx := withIO(client.WithStore(context.Background(), isoStore), &IOStreams{
		In:     strings.NewReader(""),
		Out:    io.Discard,
		ErrOut: io.Discard,
	})
	plan := forwardPlan{
		host:      client.Host{Name: "isobox", SSH: "isobox", Trusted: true},
		sessionID: "abcd2345",
		pairs:     []client.ForwardPair{{Local: 45123, RemoteHost: "127.0.0.1", Remote: 3000}},
	}
	if err := runForward(ctx, plan); err != nil {
		t.Fatalf("runForward: %v", err)
	}
	raw, err := os.ReadFile(seenFile)
	if err != nil || !strings.Contains(string(raw), ".json") {
		t.Fatalf("expected active forward marker inside isoStore/forwards while ssh ran, got %q (err=%v)", string(raw), err)
	}
	if entries, _ := os.ReadDir(filepath.Join(defStore.StateDir(), "forwards")); len(entries) != 0 {
		t.Fatalf("runForward leaked markers into DefaultStore: %v", entries)
	}
}
