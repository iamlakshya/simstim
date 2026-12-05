package version

import (
	"runtime/debug"
	"testing"
)

func TestCurrentAndResolve(t *testing.T) {
	origVer := Version
	origRead := readBuildInfo
	t.Cleanup(func() {
		Version = origVer
		readBuildInfo = origRead
	})

	// Linker-set Version takes precedence over build info.
	Version = "1.2.3"
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}, true
	}
	if got := Current(); got != "1.2.3" {
		t.Fatalf("Current() with linker version = %q, want 1.2.3", got)
	}
	if got := Resolve(); got != "1.2.3" || Version != "1.2.3" {
		t.Fatalf("Resolve() with linker version = (%q, %q), want 1.2.3", got, Version)
	}

	// Default Version falls back to build info module version without leading v.
	Version = defaultVersion
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Path: "example.com/tool", Version: "v0.4.2"}}, true
	}
	if got := Current(); got != "0.4.2" {
		t.Fatalf("Current() with module version = %q, want 0.4.2", got)
	}
	if Version != defaultVersion {
		t.Fatalf("Current() mutated Version to %q", Version)
	}
	if got := Resolve(); got != "0.4.2" || Version != "0.4.2" {
		t.Fatalf("Resolve() with module version = (%q, %q), want 0.4.2", got, Version)
	}
	if got := Module(); got != "example.com/tool" {
		t.Fatalf("Module() = %q, want example.com/tool", got)
	}

	// (devel) and +dirty versions keep defaultVersion.
	for _, modVer := range []string{"", "(devel)", "v0.4.2+dirty"} {
		Version = defaultVersion
		readBuildInfo = func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: modVer}}, true
		}
		if got := Current(); got != defaultVersion {
			t.Errorf("Current() for build version %q = %q, want %q", modVer, got, defaultVersion)
		}
	}
}
