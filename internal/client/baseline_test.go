package client_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

type homeShellTransport struct {
	home    string
	pathPre string
}

func (s *homeShellTransport) Start(context.Context, string) (client.Proc, error) {
	return nil, os.ErrInvalid
}

func (s *homeShellTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Stdin = stdin
	env := slices.Clone(os.Environ())
	replacedHome := false
	for i, e := range env {
		if strings.HasPrefix(e, "HOME=") {
			env[i] = "HOME=" + s.home
			replacedHome = true
		} else if s.pathPre != "" && strings.HasPrefix(e, "PATH=") {
			env[i] = "PATH=" + s.pathPre + string(os.PathListSeparator) + strings.TrimPrefix(e, "PATH=")
		}
	}
	if !replacedHome {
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
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh baseline probe test")
	}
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
	if strings.Contains(client.BaselineProbeCommand(), `\`) {
		t.Fatalf("BaselineProbeCommand must avoid backslash escapes, got: %s", client.BaselineProbeCommand())
	}
}

func TestBaselineProbeFailsOnUnreadableFileUnitDirOrCrontabError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("unreadable bashrc fails instead of empty hash", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX /bin/sh and chmod 000 semantics")
		}
		home := t.TempDir()
		rc := filepath.Join(home, ".bashrc")
		if err := os.WriteFile(rc, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(rc, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rc, 0o600) })

		if _, err := client.CaptureBaseline(ctx, &homeShellTransport{home: home}); err == nil {
			t.Fatal("CaptureBaseline succeeded with unreadable ~/.bashrc, want error")
		}
	})

	t.Run("unreadable systemd user dir fails", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX /bin/sh and chmod 000 semantics")
		}
		home := t.TempDir()
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		if err := os.MkdirAll(unitDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unitDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unitDir, 0o700) })

		if _, err := client.CaptureBaseline(ctx, &homeShellTransport{home: home}); err == nil {
			t.Fatal("CaptureBaseline succeeded with unreadable ~/.config/systemd/user, want error")
		}
	})

	t.Run("crontab permission error fails while no-crontab and valid crontab succeed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX /bin/sh crontab shim test")
		}
		home := t.TempDir()

		// Denied crontab must fail rather than silently become NONE.
		denyBin := t.TempDir()
		if err := os.WriteFile(filepath.Join(denyBin, "crontab"), []byte("#!/bin/sh\necho 'you (user) are not allowed to use this program (crontab)' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := client.CaptureBaseline(ctx, &homeShellTransport{home: home, pathPre: denyBin}); err == nil {
			t.Fatal("CaptureBaseline succeeded when crontab -l returned permission error, want error")
		}

		// Standard "no crontab for user" maps cleanly to NONE.
		noneBin := t.TempDir()
		if err := os.WriteFile(filepath.Join(noneBin, "crontab"), []byte("#!/bin/sh\necho 'no crontab for admin' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotNone, err := client.CaptureBaseline(ctx, &homeShellTransport{home: home, pathPre: noneBin})
		if err != nil {
			t.Fatalf("CaptureBaseline with no crontab: %v", err)
		}
		if gotNone.CrontabHash != "NONE" {
			t.Fatalf("CrontabHash = %q, want NONE", gotNone.CrontabHash)
		}

		// Present crontab produces a real hash.
		okBin := t.TempDir()
		if err := os.WriteFile(filepath.Join(okBin, "crontab"), []byte("#!/bin/sh\necho '* * * * * true'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotOK, err := client.CaptureBaseline(ctx, &homeShellTransport{home: home, pathPre: okBin})
		if err != nil {
			t.Fatalf("CaptureBaseline with valid crontab: %v", err)
		}
		if gotOK.CrontabHash == "" || gotOK.CrontabHash == "NONE" {
			t.Fatalf("CrontabHash = %q, want non-empty hash", gotOK.CrontabHash)
		}
	})

	t.Run("ParseBaselineOutput rejects incomplete or empty-hash output", func(t *testing.T) {
		now := time.Now().UTC()
		if _, err := client.ParseBaselineOutput([]byte("FILE\t~/.bashrc\t\nCRONTAB\tNONE\n"), now); err == nil {
			t.Fatal("accepted empty FILE hash")
		}
		if _, err := client.ParseBaselineOutput([]byte("FILE\t~/.bashrc\tMISSING\nCRONTAB\tNONE\n"), now); err == nil {
			t.Fatal("accepted baseline missing expected files")
		}
		var noCron strings.Builder
		for _, f := range client.BaselineFiles() {
			noCron.WriteString("FILE\t" + f + "\tMISSING\n")
		}
		if _, err := client.ParseBaselineOutput([]byte(noCron.String()), now); err == nil {
			t.Fatal("accepted baseline missing CRONTAB line")
		}
		if _, err := client.ParseBaselineOutput([]byte(noCron.String()+"CRONTAB\t\n"), now); err == nil {
			t.Fatal("accepted empty CRONTAB hash")
		}
	})
}
