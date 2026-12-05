//go:build linux

package imagetest

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestMain(m *testing.M) {
	if os.Getenv("IMAGETEST_NO_TESTHOME") == "1" {
		os.Exit(m.Run())
	}
	testhome.Main(m)
}

func TestSharedRootfsRemovedWhenTestBinaryExits(t *testing.T) {
	if os.Getenv("IMAGETEST_CHILD") == "1" {
		dir := SharedRootfs(t, []string{"sh"})
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("SharedRootfs dir %s missing: %v", dir, err)
		}
		return
	}

	for _, tc := range []struct {
		name       string
		noTesthome string
	}{
		{name: "with_testhome", noTesthome: ""},
		{name: "without_testhome_fallback", noTesthome: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := testhome.TempDir(t, "im")
			cmd := exec.Command(os.Args[0], "-test.run=^TestSharedRootfsRemovedWhenTestBinaryExits$", "-test.v")
			for _, kv := range os.Environ() {
				name, _, _ := strings.Cut(kv, "=")
				if name != "TESTHOME_ROOT" && name != "TMPDIR" && name != "IMAGETEST_CHILD" && name != "IMAGETEST_NO_TESTHOME" {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			cmd.Env = append(cmd.Env, "TMPDIR="+tmp, "IMAGETEST_CHILD=1")
			if tc.noTesthome != "" {
				cmd.Env = append(cmd.Env, "IMAGETEST_NO_TESTHOME="+tc.noTesthome)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child failed: %v\n%s", err, out)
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
		})
	}
}
