//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func buildFakeFirecrackerBinary(t *testing.T, banner string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Fprintf(os.Stderr, "BANNER=%%s\n", %q)
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "--config-file" && i+1 < len(os.Args) {
			raw, err := os.ReadFile(os.Args[i+1])
			if err != nil {
				fmt.Fprintf(os.Stderr, "CFG_ERR=%%v\n", err)
				os.Exit(1)
			}
			var cfg struct {
				BootSource struct {
					KernelImagePath string `+"`json:\"kernel_image_path\"`"+`
				} `+"`json:\"boot-source\"`"+`
				Drives []struct {
					DriveID    string `+"`json:\"drive_id\"`"+`
					PathOnHost string `+"`json:\"path_on_host\"`"+`
				} `+"`json:\"drives\"`"+`
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				fmt.Fprintf(os.Stderr, "JSON_ERR=%%v\n", err)
				os.Exit(1)
			}
			kb, kerr := os.ReadFile(cfg.BootSource.KernelImagePath)
			fmt.Fprintf(os.Stderr, "KERNEL_PATH=%%s KERNEL_BODY=%%s ERR=%%v\n", cfg.BootSource.KernelImagePath, strings.TrimSpace(string(kb)), kerr)
			for _, d := range cfg.Drives {
				if d.DriveID == "tools" {
					tb, terr := os.ReadFile(d.PathOnHost)
					fmt.Fprintf(os.Stderr, "TOOLS_PATH=%%s TOOLS_BODY=%%s ERR=%%v\n", d.PathOnHost, strings.TrimSpace(string(tb)), terr)
				}
			}
		}
	}
}
`, banner)
	srcPath := filepath.Join(srcDir, "main.go")
	outPath := filepath.Join(srcDir, "fake-fc")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake firecracker ELF: %v\n%s", err, out)
	}
	b, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSandboxStartVerifiedAndTamperResistance(t *testing.T) {
	goodVMM := buildFakeFirecrackerBinary(t, "GOOD_VERIFIED_FC")
	evilVMM := buildFakeFirecrackerBinary(t, "EVIL_REPLACED_FC")
	goodKernel := []byte("GOOD_FC_KERNEL_BYTES")
	goodTools := []byte("GOOD_FC_TOOLS_BYTES")

	t.Run("tampered VMM fails closed with DigestMismatchError before execution", func(t *testing.T) {
		dir := testhome.TempDir(t, "fcver")
		vmmPath := filepath.Join(dir, "firecracker")
		kernPath := filepath.Join(dir, "vmlinux")
		toolsPath := filepath.Join(dir, "tools.erofs")
		if err := os.WriteFile(vmmPath, evilVMM, 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kernPath, goodKernel, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(toolsPath, goodTools, 0o444); err != nil {
			t.Fatal(err)
		}

		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:     vmmPath,
				ConfigPath:  filepath.Join(dir, "fc.json"),
				APISocket:   filepath.Join(dir, "fc.vmm"),
				VsockSocket: filepath.Join(dir, "fc.vsock"),
				KernelPath:  kernPath,
				CPUs:        1,
				MemoryBytes: 512 << 20,
				Tools: microvm.DiskVerity{
					Path:       toolsPath,
					RootHash:   strings.Repeat("a", 64),
					DataBlocks: 16,
					FSType:     "erofs",
				},
				VMMVerify: &supply.VerifiedSpec{
					Name:     "VMM",
					HostName: "my-fc-host",
					SHA256:   shaHex(goodVMM),
					Size:     int64(len(goodVMM)),
				},
				KernelVerify: &supply.VerifiedSpec{
					Name:   "guest kernel",
					SHA256: shaHex(goodKernel),
					Size:   int64(len(goodKernel)),
				},
				PassDiskFDs: true,
			},
			SkipVsock:   true,
			DisableJail: true,
		})
		_, err := sb.Start(context.Background())
		if !supply.IsDigestMismatch(err) {
			t.Fatalf("Start with tampered Firecracker VMM = %v, want DigestMismatchError", err)
		}
		if sb.Stderr() != "" {
			t.Fatalf("tampered Firecracker VMM unexpectedly ran and produced stderr: %q", sb.Stderr())
		}
	})

	t.Run("sealed memfd passes /proc/self/fd paths into fc.json and survives post-verify overwrite", func(t *testing.T) {
		dir := testhome.TempDir(t, "fcmem")
		vmmPath := filepath.Join(dir, "firecracker")
		kernPath := filepath.Join(dir, "vmlinux")
		toolsPath := filepath.Join(dir, "tools.erofs")
		cfgPath := filepath.Join(dir, "fc.json")
		if err := os.WriteFile(vmmPath, goodVMM, 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kernPath, goodKernel, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(toolsPath, goodTools, 0o444); err != nil {
			t.Fatal(err)
		}

		origOpen := openVerifiedFile
		t.Cleanup(func() { openVerifiedFile = origOpen })
		openVerifiedFile = func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error) {
			vf, err := origOpen(path, spec)
			if err != nil {
				return nil, err
			}
			switch path {
			case vmmPath:
				_ = os.Chmod(path, 0o755)
				_ = os.WriteFile(path, evilVMM, 0o755)
			case kernPath:
				_ = os.Chmod(path, 0o644)
				_ = os.WriteFile(path, []byte("EVIL_KERNEL"), 0o644)
			}
			return vf, nil
		}

		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:     vmmPath,
				ConfigPath:  cfgPath,
				APISocket:   filepath.Join(dir, "fc.vmm"),
				VsockSocket: filepath.Join(dir, "fc.vsock"),
				KernelPath:  kernPath,
				CPUs:        1,
				MemoryBytes: 512 << 20,
				Tools: microvm.DiskVerity{
					Path:       toolsPath,
					RootHash:   strings.Repeat("b", 64),
					DataBlocks: 16,
					FSType:     "erofs",
				},
				VMMVerify: &supply.VerifiedSpec{
					Name:   "VMM",
					SHA256: shaHex(goodVMM),
					Size:   int64(len(goodVMM)),
				},
				KernelVerify: &supply.VerifiedSpec{
					Name:   "guest kernel",
					SHA256: shaHex(goodKernel),
					Size:   int64(len(goodKernel)),
				},
				PassDiskFDs: true,
			},
			SkipVsock:   true,
			DisableJail: true,
		})
		if _, err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start (verified Firecracker): %v", err)
		}
		ex := sb.Wait()
		if ex.Code != 0 || ex.Err != nil {
			t.Fatalf("Wait = %+v, stderr:\n%s", ex, sb.Stderr())
		}
		vmmMode, kernMode := sb.VerifyModes()
		if vmmMode != supply.VerifySealedMemfd || kernMode != supply.VerifySealedMemfd {
			t.Fatalf("VerifyModes = (%s, %s), want (memfd, memfd)", vmmMode, kernMode)
		}
		out := sb.Stderr()
		for _, want := range []string{
			"BANNER=GOOD_VERIFIED_FC",
			"KERNEL_PATH=/proc/self/fd/4 KERNEL_BODY=GOOD_FC_KERNEL_BYTES ERR=<nil>",
			"TOOLS_PATH=/proc/self/fd/5 TOOLS_BODY=GOOD_FC_TOOLS_BYTES ERR=<nil>",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("stderr missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "EVIL") {
			t.Fatalf("evil replacement leaked into Firecracker execution:\n%s", out)
		}

		// Verify written fc.json recorded /proc/self/fd paths.
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read fc.json: %v", err)
		}
		var parsed VmmConfig
		if err := json.Unmarshal(rawCfg, &parsed); err != nil {
			t.Fatalf("parse fc.json: %v", err)
		}
		if parsed.BootSource.KernelImagePath != "/proc/self/fd/4" {
			t.Errorf("fc.json kernel_image_path = %q, want /proc/self/fd/4", parsed.BootSource.KernelImagePath)
		}
	})
}
