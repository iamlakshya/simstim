package mutagen

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestMain(m *testing.M) { testhome.Main(m) }

// The tests run in a home of their own, including Mutagen's data directory
// and its short-socket fallback when a state path is long.
func TestTheTestsHaveAHomeOfTheirOwn(t *testing.T) {
	dirs := []string{
		paths.DataDir(),
		paths.RuntimeDir(),
		client.StateDir(),
		DataDir(client.StateDir()),
	}
	if runtime.GOOS != "windows" {
		longState := filepath.Join(t.TempDir(), strings.Repeat("deep-folder-name-", 6))
		dirs = append(dirs, DataDir(longState))
	}
	testhome.Check(t, dirs...)
}

// Running this package's tests in a fresh temporary folder with no inherited
// XDG_RUNTIME_DIR must leave the temporary folder completely empty on exit,
// catching any Mutagen DataDir fallback leak.
func TestMutagenTestsLeaveTempDirEmpty(t *testing.T) {
	if os.Getenv("MUTAGEN_LEAK_CHILD") == "1" {
		t.Skip("in leak-check child")
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^Test")
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "TESTHOME_ROOT", "XDG_RUNTIME_DIR", "TMPDIR", "TEMP", "TMP", "MUTAGEN_LEAK_CHILD":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env,
		"TMPDIR="+tmp,
		"TEMP="+tmp,
		"TMP="+tmp,
		"MUTAGEN_LEAK_CHILD=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child test run failed: %v\n%s", err, out)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("child left temporary entries in %s: %v", tmp, names)
	}
}
