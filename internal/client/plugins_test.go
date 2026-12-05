package client

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func writeFakePlugin(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestDiscoverAndResolvePlugins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable bit plugin discovery test")
	}
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	foo1 := writeFakePlugin(t, dir1, brand.Name+"-foo", 0o755)
	fooBar := writeFakePlugin(t, dir1, brand.Name+"-foo-bar", 0o755)
	myTool := writeFakePlugin(t, dir1, brand.Name+"-my_tool", 0o755)
	// Shadowed duplicate in dir2 must lose to dir1.
	writeFakePlugin(t, dir2, brand.Name+"-foo", 0o755)
	extra := writeFakePlugin(t, dir2, brand.Name+"-zeta", 0o755)
	// Non-executable, directory, malformed, built-in collision, and internal helpers must all be skipped.
	writeFakePlugin(t, dir1, brand.Name+"-noexec", 0o644)
	if err := os.Mkdir(filepath.Join(dir1, brand.Name+"-adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFakePlugin(t, dir1, brand.Name+"--bad", 0o755)
	writeFakePlugin(t, dir1, brand.Name+"-ls", 0o755)
	writeFakePlugin(t, dir1, brand.Name+"-ls-extra", 0o755)
	writeFakePlugin(t, dir1, brand.Name+"-ssh-config", 0o755)
	writeFakePlugin(t, dir1, brand.Name+"-ssh-config-extra", 0o755)
	writeFakePlugin(t, dir1, brand.Name+"-ssh_config", 0o755)
	writeFakePlugin(t, dir1, brand.HostBinary, 0o755)
	writeFakePlugin(t, dir1, brand.VTBinary, 0o755)
	writeFakePlugin(t, dir1, brand.LaunchBinary, 0o755)

	reserved := map[string]bool{"ls": true, "host": true, "help": true, "ssh-config": true}
	pathEnv := dir1 + string(os.PathListSeparator) + dir2
	got := DiscoverPlugins(pathEnv, "", reserved)

	wantNames := []string{"foo", "foo bar", "my-tool", "zeta"}
	gotNames := make([]string, len(got))
	byName := map[string]Plugin{}
	for i, p := range got {
		gotNames[i] = p.Name
		byName[p.Name] = p
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("discovered plugins = %v, want %v", gotNames, wantNames)
	}
	if byName["foo"].Path != foo1 {
		t.Errorf("foo path = %q, want first PATH entry %q", byName["foo"].Path, foo1)
	}
	if byName["foo bar"].Path != fooBar {
		t.Errorf("foo bar path = %q, want %q", byName["foo bar"].Path, fooBar)
	}
	if byName["my-tool"].Path != myTool {
		t.Errorf("my-tool path = %q, want %q", byName["my-tool"].Path, myTool)
	}
	if byName["zeta"].Path != extra {
		t.Errorf("zeta path = %q, want %q", byName["zeta"].Path, extra)
	}

	// Longest-prefix match selects foo-bar over foo.
	p, rest, ok := ResolvePlugin([]string{"foo", "bar", "--flag", "v"}, pathEnv, "", reserved)
	if !ok || p.Path != fooBar || !reflect.DeepEqual(rest, []string{"--flag", "v"}) {
		t.Fatalf("ResolvePlugin(foo bar) = (%+v, %v, %v), want fooBar", p, rest, ok)
	}
	// Falls back to foo when second token doesn't match a sub-plugin.
	p, rest, ok = ResolvePlugin([]string{"foo", "baz", "--x"}, pathEnv, "", reserved)
	if !ok || p.Path != foo1 || !reflect.DeepEqual(rest, []string{"baz", "--x"}) {
		t.Fatalf("ResolvePlugin(foo baz) = (%+v, %v, %v), want foo1", p, rest, ok)
	}
	// Single hyphenated token resolves both underscore-encoded and hyphen-separated plugins.
	p, rest, ok = ResolvePlugin([]string{"my-tool", "arg1"}, pathEnv, "", reserved)
	if !ok || p.Path != myTool || !reflect.DeepEqual(rest, []string{"arg1"}) {
		t.Fatalf("ResolvePlugin(my-tool) = (%+v, %v, %v), want myTool", p, rest, ok)
	}
	p, rest, ok = ResolvePlugin([]string{"foo-bar", "--help"}, pathEnv, "", reserved)
	if !ok || p.Path != fooBar || !reflect.DeepEqual(rest, []string{"--help"}) {
		t.Fatalf("ResolvePlugin(foo-bar) = (%+v, %v, %v), want fooBar", p, rest, ok)
	}
	// Built-ins (including hyphenated built-ins) and internal helpers never resolve as plugins.
	for _, blocked := range [][]string{{"ls"}, {"ls", "extra"}, {"ssh", "config"}, {"ssh", "config", "extra"}, {"ssh-config"}, {"host"}, {"vt"}, {"launch"}} {
		if mp, _, ok := ResolvePlugin(blocked, pathEnv, "", reserved); ok {
			t.Errorf("ResolvePlugin(%v) matched %+v, want blocked", blocked, mp)
		}
	}
}

func TestMatchWindowsPluginName(t *testing.T) {
	exts := parsePathExts(".EXE;.CMD")
	prefix := brand.Name + "-"
	reserved := map[string]bool{"ls": true, "help": true, "ssh-config": true}

	// Mixed-case Windows plugin normalises to lowercase so prefix stripping and
	// word parsing work identically to Unix.
	base, prio, ok := matchWindowsPluginName(strings.ToUpper(brand.Name)+"-Foo-Bar.CMD", exts)
	if !ok || prio != 1 || base != brand.Name+"-foo-bar" {
		t.Fatalf("matchWindowsPluginName = (%q, %d, %v), want (%q, 1, true)", base, prio, ok, brand.Name+"-foo-bar")
	}
	words, ok := parsePluginWords(strings.TrimPrefix(base, prefix))
	if !ok || !reflect.DeepEqual(words, []string{"foo", "bar"}) {
		t.Fatalf("parsed Windows words = (%v, %v), want [foo bar]", words, ok)
	}
	if isInternalHelperBinary(base) || isReservedPluginWords(words, reserved) {
		t.Fatalf("legitimate Windows plugin %q unexpectedly blocked", base)
	}

	// Upper/mixed-case internal helper binaries must be blocked after normalisation.
	for _, helper := range []string{
		strings.ToUpper(brand.HostBinary) + ".EXE",
		strings.ToUpper(brand.VTBinary[:1]) + brand.VTBinary[1:] + ".exe",
		strings.ToUpper(brand.LaunchBinary) + ".CMD",
	} {
		b, _, matched := matchWindowsPluginName(helper, exts)
		if !matched || !isInternalHelperBinary(b) {
			t.Errorf("Windows helper %q = (base=%q matched=%v), want blocked by isInternalHelperBinary", helper, b, matched)
		}
	}

	// Upper/mixed-case built-ins (including hyphenated ones) must be blocked by reserved.
	for _, builtin := range []string{
		brand.Name + "-LS.exe",
		strings.ToUpper(brand.Name) + "-Help.CMD",
		strings.ToUpper(brand.Name) + "-SSH-CONFIG.EXE",
	} {
		b, _, matched := matchWindowsPluginName(builtin, exts)
		if !matched {
			t.Fatalf("expected %q to match prefix/ext", builtin)
		}
		w, wok := parsePluginWords(strings.TrimPrefix(b, prefix))
		if !wok || !isReservedPluginWords(w, reserved) {
			t.Errorf("Windows built-in %q -> words %v (ok=%v), want blocked by reserved", builtin, w, wok)
		}
	}

	if _, _, ok := matchWindowsPluginName(brand.Name+"-foo.txt", exts); ok {
		t.Fatalf("unexpected match for non-executable .txt extension")
	}
}
