package wallpins

import (
	"context"
	"encoding/hex"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func TestPinLookupsAndImmutability(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		cp, err := CHVForArch(arch)
		if err != nil {
			t.Fatalf("CHVForArch(%s): %v", arch, err)
		}
		if cp.Arch != arch || !isSHA256Hex(cp.VMM.SHA256) || !isSHA256Hex(cp.CHRemote.SHA256) ||
			!isSHA256Hex(cp.Kernel.Archive.SHA256) || !isSHA256Hex(cp.Kernel.KernelSHA256) ||
			cp.VMM.Size <= 0 || cp.CHRemote.Size <= 0 || cp.Kernel.KernelSize <= 0 {
			t.Fatalf("CHVForArch(%s) returned malformed pin: %+v", arch, cp)
		}

		fp, err := FirecrackerForArch(arch)
		if err != nil {
			t.Fatalf("FirecrackerForArch(%s): %v", arch, err)
		}
		if fp.Arch != arch || !isSHA256Hex(fp.VMM.SHA256) || !isSHA256Hex(fp.VMM.ArchiveSHA256) ||
			fp.VMM.Size <= 0 || fp.Kernel != cp.Kernel {
			t.Fatalf("FirecrackerForArch(%s) returned malformed or divergent pin: %+v", arch, fp)
		}

		gp, err := GVisorForArch(arch)
		if err != nil {
			t.Fatalf("GVisorForArch(%s): %v", arch, err)
		}
		if gp.Arch != arch || !isSHA256Hex(gp.TarballSHA256) || gp.TarballSize <= 0 {
			t.Fatalf("GVisorForArch(%s) returned malformed pin: %+v", arch, gp)
		}
		for _, bin := range GVisorRequiredBinaries() {
			if !isSHA256Hex(gp.Binaries[bin]) {
				t.Errorf("GVisorForArch(%s) missing SHA-256 for %s", arch, bin)
			}
		}
	}

	// Mutating returned slice/map values must not corrupt package tables.
	bins := GVisorRequiredBinaries()
	bins[0] = "tampered"
	if got := GVisorRequiredBinaries(); got[0] != "runsc" {
		t.Fatalf("GVisorRequiredBinaries mutated package slice: %v", got)
	}
	gp, err := GVisorForArch("amd64")
	if err != nil {
		t.Fatal(err)
	}
	origRunsc := gp.Binaries["runsc"]
	gp.Binaries["runsc"] = "tampered"
	gp2, err := GVisorForArch("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if gp2.Binaries["runsc"] != origRunsc {
		t.Fatalf("GVisorForArch mutated package map: got %q, want %q", gp2.Binaries["runsc"], origRunsc)
	}

	// Unsupported architectures carry actionable Try: hints.
	for name, err := range map[string]error{
		"chv":         errOnly(CHVForArch("mips")),
		"firecracker": errOnly(FirecrackerForArch("mips")),
		"gvisor":      errOnly(GVisorForArch("mips")),
	} {
		if err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("%s unsupported arch error = %v, want error containing Try:", name, err)
		}
	}
}

func errOnly[T any](_ T, err error) error { return err }

func TestAppArmorCommandsAndProvisionScript(t *testing.T) {
	fallback := AppArmorFallbackCmd()
	if strings.Count(fallback, "sudo") != 1 {
		t.Errorf("AppArmorFallbackCmd must be one sudo command: %q", fallback)
	}
	if fallback != AppArmorInstallCmd(false, false) {
		t.Errorf("AppArmorFallbackCmd = %q, want AppArmorInstallCmd(false, false)", fallback)
	}
	if strings.Contains(fallback, "bubblewrap") {
		t.Errorf("AppArmorFallbackCmd should not reinstall bubblewrap: %q", fallback)
	}
	withBwrap := AppArmorInstallCmd(true, false)
	if !strings.Contains(withBwrap, "bubblewrap apparmor-profiles apparmor-utils") {
		t.Errorf("AppArmorInstallCmd(true, false) = %q", withBwrap)
	}
	extraOnly := AppArmorInstallCmd(false, true)
	if strings.Contains(extraOnly, "apt-get") {
		t.Errorf("AppArmorInstallCmd(false, true) should not invoke apt-get: %q", extraOnly)
	}

	script := UbuntuProvisionScript()
	for _, want := range []string{
		"#!/bin/sh",
		"bubblewrap apparmor-profiles apparmor-utils",
		AppArmorBwrapRestrict,
		AppArmorBwrapPlain,
		AppArmorBwrapExtra,
		"apparmor_parser -r",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("UbuntuProvisionScript missing %q:\n%s", want, script)
		}
	}
	if runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n rejected UbuntuProvisionScript: %v\n%s", err, out)
		}
	}
}

func TestLeafPackageImportsOnlyStdlib(t *testing.T) {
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
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote %s in %s: %v", spec.Path.Value, name, err)
			}
			if strings.Contains(path, ".") {
				t.Errorf("%s imports non-stdlib package %q; wallpins must remain a pure stdlib leaf package", name, path)
			}
		}
	}
}

func TestClientBinaryDoesNotLinkWallDrivers(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rootDir := filepath.Join("..", "..")
	cmd := exec.CommandContext(ctx, goBin, "list", "-deps", ".")
	cmd.Dir = rootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}

	forbiddenSubstrings := []string{
		"/internal/wall/",
		"/internal/jail",
		"/internal/host",
		"/internal/egress",
		"/internal/supervisor",
		"go-landlock",
		"go-seccomp-bpf",
	}
	// The client may link the egress rule data, which policy check shares
	// with the egress process (decision 0064: one source of truth), only
	// while that package stays embedded data with no code of the host.
	const rulesPkg = "/internal/egress/rules"
	var bad []string
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep = strings.TrimSpace(dep)
		if strings.HasSuffix(dep, rulesPkg) {
			continue
		}
		for _, forb := range forbiddenSubstrings {
			if strings.Contains(dep, forb) {
				bad = append(bad, dep)
				break
			}
		}
	}
	if len(bad) > 0 {
		t.Fatalf("client binary must not link host wall drivers or confinement packages; found:\n%s", strings.Join(bad, "\n"))
	}

	rules := exec.CommandContext(ctx, goBin, "list", "-f", "{{join .Imports \" \"}}", "./internal/egress/rules")
	rules.Dir = rootDir
	imps, err := rules.CombinedOutput()
	if err != nil {
		t.Fatalf("go list internal/egress/rules: %v\n%s", err, imps)
	}
	for _, imp := range strings.Fields(string(imps)) {
		if imp != "embed" {
			t.Errorf("internal/egress/rules imports %q; the client links it, so it must stay embedded data (embed only)", imp)
		}
	}
}
