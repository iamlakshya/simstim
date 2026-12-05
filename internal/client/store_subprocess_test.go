package client

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestStoreSubprocessEnvRoundTripsExplicitRoots(t *testing.T) {
	base := t.TempDir()
	// Use both non-brand-suffixed arbitrary roots and a brand-suffixed root.
	want := Roots{
		ConfigDir:  filepath.Join(base, "custom-cfg"),
		StateDir:   filepath.Join(base, "state-parent", brand.Name),
		CacheDir:   filepath.Join(base, "custom-cache"),
		RuntimeDir: filepath.Join(base, "custom-run"),
		HomeDir:    filepath.Join(base, "custom-home"),
	}
	st := NewStore(want)
	envSlice := st.SubprocessEnv([]string{
		"PATH=/usr/bin",
		"HOME=/other/home",
		"XDG_STATE_HOME=/other/state",
	})
	envMap := map[string]string{}
	for _, kv := range envSlice {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	if envMap["XDG_STATE_HOME"] != filepath.Join(base, "state-parent") {
		t.Fatalf("XDG_STATE_HOME = %q, want %q", envMap["XDG_STATE_HOME"], filepath.Join(base, "state-parent"))
	}
	if envMap["HOME"] != want.HomeDir {
		t.Fatalf("HOME = %q, want %q", envMap["HOME"], want.HomeDir)
	}

	reconstructed := RootsFromEnv(func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}, "/ignored/home")
	if reconstructed.ConfigDir != want.ConfigDir ||
		reconstructed.StateDir != want.StateDir ||
		reconstructed.CacheDir != want.CacheDir ||
		reconstructed.RuntimeDir != want.RuntimeDir ||
		reconstructed.HomeDir != want.HomeDir {
		t.Fatalf("reconstructed = %+v, want %+v", reconstructed, want)
	}
}
