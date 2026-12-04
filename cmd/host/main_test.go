package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// The tests in this binary may start it again as a session's holder.
func TestMain(m *testing.M) { hosttest.Main(m) }

// A program in session A runs the helper's own rm, and restore, on session
// B. The helper refuses before it stops anything, and B keeps running.
func TestRmFromInsideASessionIsRefused(t *testing.T) {
	hosttest.New(t)
	b, err := host.New(host.NewArgs{Name: "b", Cwd: "~", Argv: []string{"sleep", "60"}})
	if err != nil {
		t.Fatal(err)
	}
	hosttest.InSession(t, "aaaa2222")
	var pe *proto.Error
	if err := runRm([]string{b.ID}); !errors.As(err, &pe) || pe.Code != "forbidden" || pe.Hint == "" {
		t.Fatalf("rm from inside a session = %v, want forbidden with a hint", err)
	}
	if err := runRestore([]string{"--all"}); !errors.As(err, &pe) || pe.Code != "forbidden" {
		t.Fatalf("restore from inside a session = %v, want forbidden", err)
	}
	list, err := host.List()
	if err != nil || len(list) != 1 || list[0].ID != b.ID || !list[0].Alive {
		t.Fatalf("after rm from inside a session: %+v, %v", list, err)
	}
}

// The helper's own `new` reads a memory cap as the client does, and refuses a
// bad one with a hint.
func TestNewArgsMemoryMax(t *testing.T) {
	for size, want := range map[string]int64{"4G": 4 << 30, "4Gi": 4 << 30, "512MiB": 512 << 20, "auto": 0} {
		a, err := newArgs([]string{"--name", "x", "--memory-max", size, "--", "sleep", "60"})
		if err != nil || a.MemoryMax != want || a.Name != "x" || len(a.Argv) != 2 {
			t.Errorf("new --memory-max %s = %+v, %v, want a cap of %d", size, a, err, want)
		}
	}
	for _, size := range []string{"100M", "4096", "infinity", "4 gigs"} {
		_, err := newArgs([]string{"--memory-max", size})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "memory_max" || !strings.Contains(pe.Hint, api.MemorySizes) {
			t.Errorf("new --memory-max %q = %v, want a memory_max error with a hint", size, err)
		}
	}
}

func TestRunWallInstallRejectsBadArgs(t *testing.T) {
	for _, args := range [][]string{
		{"install"},
		{"install", "bogus"},
		{"install", "microvm", "extra"},
	} {
		err := runWall(args)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Hint == "" || !strings.Contains(pe.Hint, "microvm") {
			t.Errorf("runWall(%v) = %v, want *proto.Error with Hint naming microvm", args, err)
		}
		var stderr bytes.Buffer
		writeCLIError(&stderr, err)
		if !strings.Contains(stderr.String(), "\n\nTry: ") {
			t.Errorf("formatted wall error missing blank-line Try hint: %q", stderr.String())
		}
	}
}

func TestNewArgsRejectsMissingValuesUnknownFlagsAndStrayArgs(t *testing.T) {
	bad := [][]string{
		{"--agent", "shell", "--wall"},
		{"--agent", "shell", "--memory-max"},
		{"--agent", "shell", "--dir"},
		{"--agent", "shell", "--wal", "microvm"},
		{"--agent", "shell", "--bogus"},
		{"--agent", "shell", "stray-positional"},
		{"--setup", "--no-setup"},
	}
	for _, args := range bad {
		_, err := newArgs(args)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Hint == "" {
			t.Errorf("newArgs(%v) = %v, want *proto.Error with hint", args, err)
		}
	}
	a, err := newArgs([]string{"--agent", "shell", "--wall", "microvm", "--dir", "/tmp", "--mkdir", "--", "sh", "-c", "true"})
	if err != nil {
		t.Fatalf("valid newArgs: %v", err)
	}
	if a.Agent != "shell" || a.Wall != "microvm" || a.Cwd != "/tmp" || !a.MakeFolder || len(a.Argv) != 3 {
		t.Fatalf("valid newArgs = %+v", a)
	}
}

func TestImageArgParsersRejectInvalidInput(t *testing.T) {
	for _, args := range [][]string{
		{"ghcr.io/acme/dev", "--digest"},
		{"ghcr.io/acme/dev", "--arch"},
		{"ghcr.io/acme/dev", "--expected-root-hash"},
		{"ghcr.io/acme/dev", "--unknown"},
		{"ghcr.io/acme/dev", "extra-ref"},
		{"--json"},
	} {
		if _, _, err := parseImagePullArgs(args); err == nil {
			t.Errorf("parseImagePullArgs(%v) = nil, want error", args)
		}
	}
	for _, args := range [][]string{
		{"--force"},
		{"sha256:abc", "extra"},
		{"--json"},
	} {
		if _, _, err := parseImageRmArgs(args); err == nil {
			t.Errorf("parseImageRmArgs(%v) = nil, want error", args)
		}
	}
	for _, args := range [][]string{
		{"--agent"},
		{"--agent", ""},
		{"--bogus"},
		{"stray"},
	} {
		if _, _, _, err := parseImageAgentsArgs(args); err == nil {
			t.Errorf("parseImageAgentsArgs(%v) = nil, want error", args)
		}
	}
}

func TestRunCLIErrorHintFormatting(t *testing.T) {
	var stderr bytes.Buffer
	if code := runCLI([]string{"bogus-subcmd"}, &stderr); code != 1 {
		t.Fatalf("unknown command code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "Error: unknown command") || !strings.Contains(stderr.String(), "\n\nTry: ") {
		t.Fatalf("unknown command stderr = %q, want Error and blank-line Try hint", stderr.String())
	}

	stderr.Reset()
	writeCLIError(&stderr, errors.New("plain failure"))
	if !strings.Contains(stderr.String(), "Error: plain failure\n\nTry: ") {
		t.Fatalf("plain error stderr = %q, want fallback Try hint", stderr.String())
	}
}

func TestStrictFlagParsingForHostSubcommands(t *testing.T) {
	hosttest.New(t)

	// Place aged helper directories so any unintended prune execution would
	// remove the oldest entries.
	oldTime := time.Now().Add(-48 * time.Hour)
	agedDirs := make([]string, 0, 4)
	for _, ver := range []string{"0.0.1", "0.0.2", "0.0.3", "0.0.4"} {
		dir := filepath.Join(paths.BinDir(), ver)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dir, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		agedDirs = append(agedDirs, dir)
	}

	cases := []struct {
		name string
		run  func([]string) error
		bad  [][]string
	}{
		{
			name: "ls",
			run:  runLs,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
		{
			name: "doctor",
			run:  runDoctor,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
		{
			name: "wall probe",
			run:  runWall,
			bad:  [][]string{{"probe", "--help"}, {"probe", "--bogus"}, {"probe", "--json", "extra"}, {"probe", "extra"}},
		},
		{
			name: "restore",
			run:  runRestore,
			bad:  [][]string{{"--help"}, {"--dry-run"}, {"--bogus"}, {"--all", "extra"}, {"extra"}},
		},
		{
			name: "prune",
			run:  runPrune,
			bad:  [][]string{{"--help"}, {"--dry-run"}, {"--json"}, {"--bogus"}, {"extra"}},
		},
		{
			name: "image ls",
			run:  runImageLs,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
	}

	for _, tc := range cases {
		for _, args := range tc.bad {
			err := tc.run(args)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != "usage" || pe.Hint == "" {
				t.Errorf("%s(%v) = %v, want usage *proto.Error with hint", tc.name, args, err)
			}
		}
	}

	if err := runImageLs([]string{"--bogus"}); err == nil || !strings.Contains(err.Error(), `image ls: unknown flag "--bogus"`) {
		t.Errorf("runImageLs(--bogus) = %v, want image ls: unknown flag", err)
	}

	// Confirm rejected prune flags did not delete any aged helper directory.
	for _, dir := range agedDirs {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("rejected prune deleted %s: %v", dir, err)
		}
	}
}
