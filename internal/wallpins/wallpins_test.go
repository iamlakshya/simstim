package wallpins

import (
	"context"
	"encoding/hex"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	tomlv2 "github.com/pelletier/go-toml/v2"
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
			cp.VMM.Size <= 0 || cp.CHRemote.Size <= 0 || cp.Kernel.Archive.Size <= 0 || cp.Kernel.KernelSize <= 0 {
			t.Fatalf("CHVForArch(%s) returned malformed pin: %+v", arch, cp)
		}

		fp, err := FirecrackerForArch(arch)
		if err != nil {
			t.Fatalf("FirecrackerForArch(%s): %v", arch, err)
		}
		if fp.Arch != arch || !isSHA256Hex(fp.VMM.SHA256) || !isSHA256Hex(fp.VMM.ArchiveSHA256) ||
			fp.VMM.ArchiveSize <= 0 || fp.VMM.Size <= 0 || fp.Kernel != cp.Kernel {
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
	fcKernels := FirecrackerSupportedHostKernels()
	origFirst := fcKernels[0]
	fcKernels[0] = KernelVersion{Major: 99, Minor: 99}
	if got := FirecrackerSupportedHostKernels(); got[0] != origFirst {
		t.Fatalf("FirecrackerSupportedHostKernels mutated package slice: got %v, want first %v", got, origFirst)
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

func TestWallpinsMatchSupplyLock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "guest", "supply.lock"))
	if err != nil {
		t.Fatalf("read guest/supply.lock: %v", err)
	}
	var lock struct {
		Pin []struct {
			Name   string `toml:"name"`
			Ref    string `toml:"ref"`
			Commit string `toml:"commit"`
		} `toml:"pin"`
		Kernel struct {
			KataVersion   string `toml:"kata_version"`
			Version       string `toml:"version"`
			ArchiveMember string `toml:"archive_member"`
			ConfigMember  string `toml:"config_member"`
			AMD64         struct {
				URL           string `toml:"url"`
				ArchiveSHA256 string `toml:"archive_sha256"`
				ArchiveSize   int64  `toml:"archive_size"`
				SHA256        string `toml:"sha256"`
				Size          int64  `toml:"size"`
				ConfigSHA256  string `toml:"config_sha256"`
				ConfigSize    int64  `toml:"config_size"`
			} `toml:"amd64"`
			ARM64 struct {
				URL           string `toml:"url"`
				ArchiveSHA256 string `toml:"archive_sha256"`
				ArchiveSize   int64  `toml:"archive_size"`
				SHA256        string `toml:"sha256"`
				Size          int64  `toml:"size"`
				ConfigSHA256  string `toml:"config_sha256"`
				ConfigSize    int64  `toml:"config_size"`
			} `toml:"arm64"`
		} `toml:"kernel"`
		VMM []struct {
			Name          string `toml:"name"`
			Version       string `toml:"version"`
			AdvisoryFloor string `toml:"advisory_floor"`
			HostKernel    string `toml:"host_kernel"`
			AMD64         struct {
				URL           string `toml:"url"`
				ArchiveSHA256 string `toml:"archive_sha256"`
				ArchiveSize   int64  `toml:"archive_size"`
				ArchiveMember string `toml:"archive_member"`
				SHA256        string `toml:"sha256"`
				Size          int64  `toml:"size"`
			} `toml:"amd64"`
			ARM64 struct {
				URL           string `toml:"url"`
				ArchiveSHA256 string `toml:"archive_sha256"`
				ArchiveSize   int64  `toml:"archive_size"`
				ArchiveMember string `toml:"archive_member"`
				SHA256        string `toml:"sha256"`
				Size          int64  `toml:"size"`
			} `toml:"arm64"`
			RemoteAMD64 struct {
				URL    string `toml:"url"`
				SHA256 string `toml:"sha256"`
				Size   int64  `toml:"size"`
			} `toml:"remote_amd64"`
			RemoteARM64 struct {
				URL    string `toml:"url"`
				SHA256 string `toml:"sha256"`
				Size   int64  `toml:"size"`
			} `toml:"remote_arm64"`
		} `toml:"vmm"`
	}
	if err := tomlv2.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("parse guest/supply.lock: %v", err)
	}

	pinsByName := map[string]struct{ ref, commit string }{}
	for _, p := range lock.Pin {
		pinsByName[p.Name] = struct{ ref, commit string }{p.Ref, p.Commit}
	}
	if gv := pinsByName["gvisor"]; gv.ref != GVisorRelease || gv.commit != GVisorCommit {
		t.Errorf("gVisor pin (%s, %s) != supply.lock (%s, %s)", GVisorRelease, GVisorCommit, gv.ref, gv.commit)
	}
	if chvPin := pinsByName["cloud-hypervisor"]; chvPin.ref != "v"+CHVVersion {
		t.Errorf("CHVVersion v%s != supply.lock %s", CHVVersion, chvPin.ref)
	}
	if fcPin := pinsByName["firecracker"]; fcPin.ref != "v"+FirecrackerVersion {
		t.Errorf("FirecrackerVersion v%s != supply.lock %s", FirecrackerVersion, fcPin.ref)
	}
	if kataPin := pinsByName["kata-kernel"]; kataPin.ref != CHVKataVersion {
		t.Errorf("CHVKataVersion %s != supply.lock %s", CHVKataVersion, kataPin.ref)
	}
	if lock.Kernel.KataVersion != CHVKataVersion || lock.Kernel.Version != CHVKernelVersion ||
		lock.Kernel.ArchiveMember != kataKernelFile || lock.Kernel.ConfigMember != kataConfigFile {
		t.Errorf("kernel metadata mismatch against supply.lock: %+v", lock.Kernel)
	}
	for _, tc := range []struct {
		arch string
		want struct {
			URL           string `toml:"url"`
			ArchiveSHA256 string `toml:"archive_sha256"`
			ArchiveSize   int64  `toml:"archive_size"`
			SHA256        string `toml:"sha256"`
			Size          int64  `toml:"size"`
			ConfigSHA256  string `toml:"config_sha256"`
			ConfigSize    int64  `toml:"config_size"`
		}
	}{
		{"amd64", lock.Kernel.AMD64},
		{"arm64", lock.Kernel.ARM64},
	} {
		cp, _ := CHVForArch(tc.arch)
		k := cp.Kernel
		if k.Archive.URL != tc.want.URL || k.Archive.SHA256 != tc.want.ArchiveSHA256 || k.Archive.Size != tc.want.ArchiveSize ||
			k.KernelSHA256 != tc.want.SHA256 || k.KernelSize != tc.want.Size ||
			k.ConfigSHA256 != tc.want.ConfigSHA256 || k.ConfigSize != tc.want.ConfigSize {
			t.Errorf("kernel %s pins diverged from supply.lock", tc.arch)
		}
	}
	if !CHVHostKernelSupported(6, 8) || !CHVHostKernelSupported(7, 0) || CHVHostKernelSupported(6, 7) {
		t.Errorf("CHVHostKernelSupported disagrees with CHVMinHostKernel=%s", CHVMinHostKernel())
	}
	if !FirecrackerHostKernelSupported(5, 10) || !FirecrackerHostKernelSupported(6, 1) || !FirecrackerHostKernelSupported(6, 18) || FirecrackerHostKernelSupported(6, 12) {
		t.Errorf("FirecrackerHostKernelSupported disagrees with FirecrackerSupportedHostKernels=%v", FirecrackerSupportedHostKernels())
	}
	if got := FirecrackerHostKernelsDisplay(); got != "5.10, 6.1 or 6.18" {
		t.Errorf("FirecrackerHostKernelsDisplay() = %q, want %q", got, "5.10, 6.1 or 6.18")
	}

	for _, v := range lock.VMM {
		switch v.Name {
		case "cloud-hypervisor":
			if v.Version != CHVVersion || v.AdvisoryFloor != CHVAdvisoryFloor || v.HostKernel != CHVMinHostKernelConstraint() {
				t.Errorf("CHV metadata mismatch: %+v", v)
			}
			amd, _ := CHVForArch("amd64")
			if amd.VMM.URL != v.AMD64.URL || amd.VMM.SHA256 != v.AMD64.SHA256 || amd.VMM.Size != v.AMD64.Size ||
				amd.CHRemote.URL != v.RemoteAMD64.URL || amd.CHRemote.SHA256 != v.RemoteAMD64.SHA256 || amd.CHRemote.Size != v.RemoteAMD64.Size {
				t.Errorf("CHV amd64 pins diverged from supply.lock")
			}
			arm, _ := CHVForArch("arm64")
			if arm.VMM.URL != v.ARM64.URL || arm.VMM.SHA256 != v.ARM64.SHA256 || arm.VMM.Size != v.ARM64.Size ||
				arm.CHRemote.URL != v.RemoteARM64.URL || arm.CHRemote.SHA256 != v.RemoteARM64.SHA256 || arm.CHRemote.Size != v.RemoteARM64.Size {
				t.Errorf("CHV arm64 pins diverged from supply.lock")
			}
		case "firecracker":
			if v.Version != FirecrackerVersion || v.AdvisoryFloor != FirecrackerAdvisoryFloor || v.HostKernel != FirecrackerHostKernelsConstraint() {
				t.Errorf("Firecracker metadata mismatch: %+v", v)
			}
			amd, _ := FirecrackerForArch("amd64")
			if amd.VMM.URL != v.AMD64.URL || amd.VMM.ArchiveSHA256 != v.AMD64.ArchiveSHA256 || amd.VMM.ArchiveSize != v.AMD64.ArchiveSize ||
				amd.VMM.ArchiveMember != v.AMD64.ArchiveMember || amd.VMM.SHA256 != v.AMD64.SHA256 || amd.VMM.Size != v.AMD64.Size {
				t.Errorf("Firecracker amd64 pins diverged from supply.lock")
			}
			arm, _ := FirecrackerForArch("arm64")
			if arm.VMM.URL != v.ARM64.URL || arm.VMM.ArchiveSHA256 != v.ARM64.ArchiveSHA256 || arm.VMM.ArchiveSize != v.ARM64.ArchiveSize ||
				arm.VMM.ArchiveMember != v.ARM64.ArchiveMember || arm.VMM.SHA256 != v.ARM64.SHA256 || arm.VMM.Size != v.ARM64.Size {
				t.Errorf("Firecracker arm64 pins diverged from supply.lock")
			}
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
