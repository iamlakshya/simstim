package client_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

type homeShellTransport struct {
	home string
}

func (s *homeShellTransport) Start(context.Context, string) (client.Proc, error) {
	return nil, os.ErrInvalid
}

func (s *homeShellTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Stdin = stdin
	env := slices.Clone(os.Environ())
	replaced := false
	for i, e := range env {
		if strings.HasPrefix(e, "HOME=") {
			env[i] = "HOME=" + s.home
			replaced = true
		}
	}
	if !replaced {
		env = append(env, "HOME="+s.home)
	}
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

func (s *homeShellTransport) ReachHint() string { return "test shell" }

func TestBaselineCaptureSaveLoadAndDiff(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("export A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "existing.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tr := &homeShellTransport{home: home}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	before, err := client.CaptureBaseline(ctx, tr)
	if err != nil {
		t.Fatalf("CaptureBaseline before: %v", err)
	}
	if err := client.SaveBaseline("box", before); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	loaded, ok, err := client.LoadBaseline("box")
	if err != nil || !ok {
		t.Fatalf("LoadBaseline = ok:%v err:%v", ok, err)
	}
	if diff := client.DiffBaseline(loaded, before, nil); len(diff) != 0 {
		t.Fatalf("identical baseline diff = %v, want empty", diff)
	}

	// Mutate ~/.bashrc and add an unexpected systemd user unit.
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("export A=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "rogue.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := client.CaptureBaseline(ctx, tr)
	if err != nil {
		t.Fatalf("CaptureBaseline after: %v", err)
	}
	diff := client.DiffBaseline(loaded, after, nil)
	want := []string{"~/.bashrc", "~/.config/systemd/user/rogue.service"}
	if !slices.Equal(diff, want) {
		t.Fatalf("DiffBaseline = %v, want %v", diff, want)
	}

	// Ignored unit names are filtered out.
	diffIgnored := client.DiffBaseline(loaded, after, []string{"rogue.service"})
	if !slices.Equal(diffIgnored, []string{"~/.bashrc"}) {
		t.Fatalf("DiffBaseline(ignore rogue.service) = %v, want [~/.bashrc]", diffIgnored)
	}

	// Crontab diff works directly on parsed baselines.
	afterCron := before
	afterCron.CrontabHash = "deadbeef"
	if got := client.DiffBaseline(before, afterCron, nil); !slices.Equal(got, []string{"crontab"}) {
		t.Fatalf("DiffBaseline crontab = %v, want [crontab]", got)
	}

	if err := client.DeleteBaseline("box"); err != nil {
		t.Fatalf("DeleteBaseline: %v", err)
	}
	if _, ok, err := client.LoadBaseline("box"); err != nil || ok {
		t.Fatalf("LoadBaseline after delete = ok:%v err:%v", ok, err)
	}
}

func TestBaselineFilesReturnsDefensiveCopy(t *testing.T) {
	got := client.BaselineFiles()
	if len(got) == 0 {
		t.Fatal("BaselineFiles returned empty slice")
	}
	orig := got[0]
	got[0] = "~/tampered"
	again := client.BaselineFiles()
	if again[0] != orig {
		t.Fatalf("mutating BaselineFiles() changed internal slice: got %q, want %q", again[0], orig)
	}
	if strings.Contains(client.BaselineProbeCommand(), "tampered") {
		t.Fatal("BaselineProbeCommand reflected mutation of BaselineFiles()")
	}
}
