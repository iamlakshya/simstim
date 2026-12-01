package gvisor

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
)

func TestPrepareBundleSucceedsOnRetryOverReadOnlyEtc(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	state := filepath.Join(tmp, "state")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	bundleDir := filepath.Join(tmp, "bundle")
	spec := Spec{
		SessionID:      "retry01",
		SessionDir:     tmp,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/repo",
		StateHost:      state,
		StateDirs:      []string{".claude/projects"},
		HostUID:        1000,
		HostGID:        1000,
	}

	if _, err := PrepareBundle(bundleDir, spec); err != nil {
		t.Fatalf("first PrepareBundle: %v", err)
	}
	if _, err := PrepareBundle(bundleDir, spec); err != nil {
		t.Fatalf("second PrepareBundle over existing 0444 etc files failed: %v", err)
	}

	// Simulate an interrupted prior attempt that left a read-only etc/passwd
	// behind without config.json.
	partialDir := filepath.Join(tmp, "bundle-partial")
	if err := os.MkdirAll(filepath.Join(partialDir, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partialDir, "etc", "passwd"), []byte("partial"), 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBundle(partialDir, spec); err != nil {
		t.Fatalf("PrepareBundle retry over partial 0444 etc failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(partialDir, "config.json")); err != nil {
		t.Fatalf("config.json missing after retry: %v", err)
	}
}

func TestValidateStateDirRefusesStartupPathsAndAncestors(t *testing.T) {
	refused := []string{
		".bashrc",
		".bash_logout",
		".zlogin",
		".zlogout",
		".kshrc",
		".cshrc",
		".tcshrc",
		".login",
		".claude",
		".claude/settings.json",
		".claude/settings.local.json",
		".config",
		".config/fish",
		".config/fish/config.fish",
		".config/fish/conf.d",
		".config/fish/conf.d/evil.fish",
		".gitconfig",
		".config/git",
		".config/git/config",
	}
	for _, rel := range refused {
		if err := guestenv.ValidateStateDir("gvisor wall", rel); err == nil {
			t.Errorf("ValidateStateDir(%q) = nil, want refusal", rel)
		}
	}

	for _, okRel := range []string{".claude/projects", ".codex/sessions", ".local/share/opencode", ".config/opencode"} {
		if err := guestenv.ValidateStateDir("gvisor wall", okRel); err != nil {
			t.Errorf("ValidateStateDir(%q) = %v, want nil", okRel, err)
		}
	}
}

func TestBuildBundlePlanParentCacheDoesNotShadowChildStateDir(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	stateHost := filepath.Join(tmp, "state")
	cacheHost := filepath.Join(tmp, "caches")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, stateHost, cacheHost, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildBundlePlan(filepath.Join(tmp, "bundle"), Spec{
		SessionID:      "gvorder1",
		SessionDir:     tmp,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/repo",
		StateHost:      stateHost,
		StateDirs:      []string{".local/share/opencode", ".cache/shared"},
		CacheHost:      cacheHost,
		CacheDirs:      []string{".local/share", ".cache/shared"},
		HostUID:        1000,
		HostGID:        1000,
	})
	if err != nil {
		t.Fatalf("BuildBundlePlan: %v", err)
	}

	cacheIdx, stateIdx, sharedIdx := -1, -1, -1
	for i, m := range plan.Config.Mounts {
		switch m.Destination {
		case "/home/agent/.local/share":
			cacheIdx = i
		case "/home/agent/.local/share/opencode":
			stateIdx = i
		case "/home/agent/.cache/shared":
			sharedIdx = i
		}
	}
	if cacheIdx < 0 || stateIdx < 0 {
		t.Fatalf("missing expected mounts: cacheIdx=%d stateIdx=%d", cacheIdx, stateIdx)
	}
	if cacheIdx >= stateIdx {
		t.Fatalf("parent cache mounted at index %d after child state mount at index %d (shadows agent state)", cacheIdx, stateIdx)
	}
	if sharedIdx < 0 || plan.Config.Mounts[sharedIdx].Source != filepath.Join(stateHost, ".cache", "shared") {
		t.Fatalf("shared path mounted from %+v, want state host", plan.Config.Mounts[sharedIdx])
	}
}

func TestAppendHomeParentTmpfsStopsAtAncestorBindMount(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	stateHost := filepath.Join(tmp, "state")
	cacheHost := filepath.Join(tmp, "caches")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, stateHost, cacheHost, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildBundlePlan(filepath.Join(tmp, "bundle"), Spec{
		SessionID:      "gvnest1",
		SessionDir:     tmp,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/repo",
		StateHost:      stateHost,
		StateDirs:      []string{".local/share/vendor/app"},
		CacheHost:      cacheHost,
		CacheDirs:      []string{".local/share"},
		HostUID:        1000,
		HostGID:        1000,
	})
	if err != nil {
		t.Fatalf("BuildBundlePlan: %v", err)
	}

	var sawLocalTmpfs, sawVendorTmpfs bool
	for _, m := range plan.Config.Mounts {
		if m.Type == "tmpfs" && m.Destination == "/home/agent/.local" {
			sawLocalTmpfs = true
		}
		if m.Type == "tmpfs" && m.Destination == "/home/agent/.local/share/vendor" {
			sawVendorTmpfs = true
		}
	}
	if !sawLocalTmpfs {
		t.Fatal("missing expected parent tmpfs for /home/agent/.local above /home/agent/.local/share bind")
	}
	if sawVendorTmpfs {
		t.Fatal("unexpected shadowed tmpfs emitted for /home/agent/.local/share/vendor inside /home/agent/.local/share bind")
	}
}

func TestGVisorDoesNotImportProcessDriver(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", spec.Path.Value, err)
			}
			if strings.HasSuffix(p, "/internal/wall/process") {
				t.Errorf("%s imports %q; gVisor must not depend on the process wall driver", name, p)
			}
		}
	}
}
