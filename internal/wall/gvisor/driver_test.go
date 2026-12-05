package gvisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/wall"
)

func TestDriverPrepareRequiresImageAndRoundTrips(t *testing.T) {
	tmp := t.TempDir()
	helper := filepath.Join(tmp, "helper")
	rootfs := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}
	drv := Driver{}
	if drv.Name() != "gvisor" || drv.Level() != wall.GVisor {
		t.Fatalf("driver = (%q, %v)", drv.Name(), drv.Level())
	}
	_, err := drv.Prepare(context.Background(), wall.Spec{
		ID:         "s1",
		SessionDir: filepath.Join(tmp, "sess-no-img"),
		Helper:     helper,
	})
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Prepare without Image = %v, want error with Try: hint", err)
	}

	sessDir := filepath.Join(tmp, "sess-ok")
	sb, err := drv.Prepare(context.Background(), wall.Spec{
		ID:         "s2",
		SessionDir: sessDir,
		Helper:     helper,
		Image:      &wall.ImageRef{Ref: "debian:trixie", Path: rootfs},
		StateDirs:  []string{".claude/projects"},
	})
	if err != nil || sb == nil {
		t.Fatalf("Prepare valid = %v, %v", sb, err)
	}
	reopened, err := drv.Open(context.Background(), sessDir)
	if err != nil || reopened == nil {
		t.Fatalf("Open = %v, %v", reopened, err)
	}
}
