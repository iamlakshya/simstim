//go:build linux

package chv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func testSHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// buildFakeVMMBinary compiles a tiny native ELF binary that prints a fixed
// banner, argv, and the contents of --kernel and --disk /proc/self/fd/N files
// to stderr, then exits 0. Using a real ELF exercises execve("/proc/self/fd/3")
// directly without relying on binfmt_script.
func buildFakeVMMBinary(t *testing.T, banner string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Fprintf(os.Stderr, "BANNER=%%s\n", %q)
	fmt.Fprintf(os.Stderr, "ARGV=%%s\n", strings.Join(os.Args[1:], " "))
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "--kernel" && i+1 < len(os.Args) {
			b, err := os.ReadFile(os.Args[i+1])
			fmt.Fprintf(os.Stderr, "KERNEL_PATH=%%s KERNEL_BODY=%%s ERR=%%v\n", os.Args[i+1], strings.TrimSpace(string(b)), err)
		}
		if strings.HasPrefix(os.Args[i], "path=") && strings.Contains(os.Args[i], "serial=tools") {
			p := strings.TrimPrefix(strings.Split(os.Args[i], ",")[0], "path=")
			b, err := os.ReadFile(p)
			fmt.Fprintf(os.Stderr, "TOOLS_PATH=%%s TOOLS_BODY=%%s ERR=%%v\n", p, strings.TrimSpace(string(b)), err)
		}
	}
}
`, banner)
	srcPath := filepath.Join(srcDir, "main.go")
	outPath := filepath.Join(srcDir, "fake-vmm")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake VMM ELF: %v\n%s", err, out)
	}
	b, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func stageStoredRuntime(t *testing.T, vmmBytes, kernBytes, toolsBytes []byte) RuntimeBundle {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ArtefactsRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	writeArt := func(name, kind string, data []byte, mode os.FileMode, withFSV bool) api.RuntimeAsset {
		h := testSHA256Hex(data)
		p := paths.ArtefactFile(h)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		fsv := ""
		if withFSV {
			fsv = supply.FSVerityDigestBytes(data)
		}
		return api.RuntimeAsset{
			Kind:     kind,
			Name:     name,
			Arch:     runtime.GOARCH,
			SHA256:   h,
			FSVerity: fsv,
			Size:     int64(len(data)),
		}
	}

	vmm := writeArt("cloud-hypervisor-"+runtime.GOARCH, "vmm", vmmBytes, 0o555, true)
	rem := writeArt("ch-remote-"+runtime.GOARCH, "ch-remote", []byte("#!/bin/sh\nexit 0\n"), 0o555, true)
	kern := writeArt("vmlinux-"+runtime.GOARCH, "kernel", kernBytes, 0o444, true)
	tools := writeArt("tools-"+runtime.GOARCH+".erofs", "tools", toolsBytes, 0o444, false)

	toolsJSON, _ := json.Marshal(microvm.ToolsRecord{
		Path:       paths.ArtefactFile(tools.SHA256),
		RootHash:   strings.Repeat("a", 64),
		DataBlocks: 16,
		FSType:     "erofs",
	})
	if err := os.WriteFile(paths.ArtefactFile(tools.SHA256)+".json", toolsJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	labelDoc, _ := json.Marshal(api.StoredRuntimeLabel{
		Runtime: RuntimeLabel,
		Items:   []api.RuntimeAsset{vmm, rem, kern, tools},
	})
	if err := os.WriteFile(paths.RuntimeLabelFile(RuntimeLabel), labelDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := ResolveRuntimeBundle(RuntimeLabel)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundle: %v", err)
	}
	return bundle
}

func TestSandboxStartVerifiedFromStoreBothPathsAndTamperResistance(t *testing.T) {
	goodVMM := buildFakeVMMBinary(t, "GOOD_VERIFIED_VMM")
	evilVMM := buildFakeVMMBinary(t, "EVIL_REPLACED_VMM")
	goodKernel := []byte("GOOD_VERIFIED_KERNEL_BYTES")
	goodTools := []byte("GOOD_TOOLS_IMAGE_BYTES")

	t.Run("sealed memfd path survives rename and in-place overwrite after verification", func(t *testing.T) {
		bundle := stageStoredRuntime(t, goodVMM, goodKernel, goodTools)
		if !strings.HasPrefix(bundle.VMM, paths.ArtefactsSHA256Dir()) {
			t.Fatalf("VMM path %q is not in artefacts/sha256 store", bundle.VMM)
		}
		// Tools image must never have fs-verity enabled in the store.
		if tf, err := os.Open(bundle.Tools.Path); err == nil {
			_, merr := supply.MeasureFSVerity(tf)
			_ = tf.Close()
			if !errors.Is(merr, supply.ErrNoFSVerity) {
				t.Fatalf("tools image unexpectedly has fs-verity: err=%v", merr)
			}
		}

		// Intercept openVerifiedFile to run the real OpenVerified (sealed memfd)
		// and IMMEDIATELY overwrite + rename an evil binary over bundle.VMM and
		// bundle.Kernel between verification and execve (spec 20.5).
		origOpen := openVerifiedFile
		t.Cleanup(func() { openVerifiedFile = origOpen })
		openVerifiedFile = func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error) {
			vf, err := origOpen(path, spec)
			if err != nil {
				return nil, err
			}
			switch path {
			case bundle.VMM:
				_ = os.Chmod(path, 0o755)
				_ = os.WriteFile(path, evilVMM, 0o755)
				tmpEvil := path + ".swap"
				_ = os.WriteFile(tmpEvil, evilVMM, 0o555)
				_ = os.Rename(tmpEvil, path)
			case bundle.Kernel:
				_ = os.Chmod(path, 0o644)
				_ = os.WriteFile(path, []byte("EVIL_KERNEL_BYTES"), 0o644)
			}
			return vf, nil
		}

		dir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:      bundle.VMM,
				CHRemotePath: bundle.CHRemote,
				APISocket:    filepath.Join(dir, "m.vmm"),
				VsockSocket:  filepath.Join(dir, "m.vsock"),
				KernelPath:   bundle.Kernel,
				CPUs:         1,
				MemoryBytes:  512 << 20,
				Tools:        bundle.Tools,
				VMMVerify:    bundle.VMMVerify,
				KernelVerify: bundle.KernelVerify,
				PassDiskFDs:  true,
			},
			SkipVsock:   true,
			DisableJail: true,
		})
		if _, err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start (sealed memfd): %v", err)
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
			"BANNER=GOOD_VERIFIED_VMM",
			"KERNEL_PATH=/proc/self/fd/4 KERNEL_BODY=GOOD_VERIFIED_KERNEL_BYTES ERR=<nil>",
			"TOOLS_PATH=/proc/self/fd/5 TOOLS_BODY=GOOD_TOOLS_IMAGE_BYTES ERR=<nil>",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("stderr missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "EVIL") {
			t.Fatalf("evil replacement leaked into execution:\n%s", out)
		}
	})

	t.Run("fs-verity path runs store descriptor directly and survives rename", func(t *testing.T) {
		bundle := stageStoredRuntime(t, goodVMM, goodKernel, goodTools)

		// Inject a fake fs-verity OpenVerified that returns read-only store FDs
		// with Mode=VerifyFSVerity, then immediately renames evil files over the
		// store paths between check and start (spec 20.5).
		origOpen := openVerifiedFile
		t.Cleanup(func() { openVerifiedFile = origOpen })
		openVerifiedFile = func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error) {
			f, err := supply.OpenReadOnlyNoFollow(path)
			if err != nil {
				return nil, err
			}
			gotFSV, _, err := supply.FileFSVerityDigest(path)
			if err != nil || gotFSV != spec.FSVerity {
				_ = f.Close()
				return nil, errors.New("unexpected fsverity mismatch in test")
			}
			// Rename evil replacement over path after open!
			swap := path + ".swap"
			if path == bundle.VMM {
				_ = os.WriteFile(swap, evilVMM, 0o555)
			} else {
				_ = os.WriteFile(swap, []byte("EVIL_KERNEL_SWAP"), 0o444)
			}
			_ = os.Rename(swap, path)
			return &supply.VerifiedFile{
				File:   f,
				Mode:   supply.VerifyFSVerity,
				Digest: gotFSV,
				Size:   spec.Size,
			}, nil
		}

		// Also verify jailCommand receives --landlock ON and /proc/self/fd/3..5 without binding store paths.
		var capturedSpec jail.Spec
		origJail := jailCommand
		t.Cleanup(func() { jailCommand = origJail })
		jailCommand = func(ctx context.Context, s jail.Spec) (*exec.Cmd, error) {
			capturedSpec = s
			cmd := exec.CommandContext(ctx, s.Argv[0], s.Argv[1:]...)
			cmd.ExtraFiles = s.Files
			return cmd, nil
		}

		dir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:      bundle.VMM,
				CHRemotePath: bundle.CHRemote,
				APISocket:    filepath.Join(dir, "fv.vmm"),
				VsockSocket:  filepath.Join(dir, "fv.vsock"),
				KernelPath:   bundle.Kernel,
				CPUs:         1,
				MemoryBytes:  512 << 20,
				Tools:        bundle.Tools,
				VMMVerify:    bundle.VMMVerify,
				KernelVerify: bundle.KernelVerify,
				PassDiskFDs:  true,
			},
			SkipVsock: true,
		})
		if _, err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start (fs-verity): %v", err)
		}
		ex := sb.Wait()
		if ex.Code != 0 || ex.Err != nil {
			t.Fatalf("Wait = %+v, stderr:\n%s", ex, sb.Stderr())
		}
		vmmMode, kernMode := sb.VerifyModes()
		if vmmMode != supply.VerifyFSVerity || kernMode != supply.VerifyFSVerity {
			t.Fatalf("VerifyModes = (%s, %s), want (fsverity, fsverity)", vmmMode, kernMode)
		}
		if capturedSpec.Argv[0] != "/proc/self/fd/3" || !slices.Contains(capturedSpec.Argv, "--landlock") {
			t.Fatalf("fs-verity jail argv = %q, want /proc/self/fd/3 and --landlock", capturedSpec.Argv)
		}
		for _, b := range capturedSpec.Binds {
			if b.Src == bundle.VMM || b.Src == bundle.Kernel || b.Src == bundle.Tools.Path {
				t.Errorf("store path %q should not be bind-mounted when passed as descriptor", b.Src)
			}
		}
		out := sb.Stderr()
		if !strings.Contains(out, "BANNER=GOOD_VERIFIED_VMM") ||
			!strings.Contains(out, "KERNEL_BODY=GOOD_VERIFIED_KERNEL_BYTES") ||
			strings.Contains(out, "EVIL") {
			t.Fatalf("unexpected stderr on fs-verity rename test:\n%s", out)
		}
	})

	t.Run("tampered VMM stops start with digest_mismatch without executing", func(t *testing.T) {
		bundle := stageStoredRuntime(t, goodVMM, goodKernel, goodTools)
		// Corrupt the VMM in the store before Start.
		_ = os.Chmod(bundle.VMM, 0o755)
		if err := os.WriteFile(bundle.VMM, evilVMM, 0o555); err != nil {
			t.Fatal(err)
		}
		vmmSpec := *bundle.VMMVerify
		vmmSpec.HostName = "my-vps"

		dir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:      bundle.VMM,
				CHRemotePath: bundle.CHRemote,
				APISocket:    filepath.Join(dir, "bad.vmm"),
				VsockSocket:  filepath.Join(dir, "bad.vsock"),
				KernelPath:   bundle.Kernel,
				CPUs:         1,
				MemoryBytes:  512 << 20,
				Tools:        bundle.Tools,
				VMMVerify:    &vmmSpec,
				KernelVerify: bundle.KernelVerify,
			},
			SkipVsock:   true,
			DisableJail: true,
		})
		_, err := sb.Start(context.Background())
		if !supply.IsDigestMismatch(err) {
			t.Fatalf("Start with tampered VMM = %v, want DigestMismatchError", err)
		}
		if !strings.Contains(err.Error(), "my-vps") || !strings.Contains(err.Error(), "host upgrade my-vps") {
			t.Fatalf("digest_mismatch error missing host/upgrade hint: %v", err)
		}
		if sb.Stderr() != "" {
			t.Fatalf("tampered VMM unexpectedly produced stderr: %q", sb.Stderr())
		}
	})
}

func TestPrepareLaunchMemfdKernelLayersJailRules(t *testing.T) {
	dir := shortSockDir(t)
	vmm := filepath.Join(dir, "vmm")
	kern := filepath.Join(dir, "vmlinux")
	tools := filepath.Join(dir, "tools.erofs")
	if err := os.WriteFile(vmm, []byte("vmm-bin"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("kern-bin"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tools, []byte("tools-bin"), 0o444); err != nil {
		t.Fatal(err)
	}

	cfg := VMConfig{
		VMMPath:     vmm,
		APISocket:   filepath.Join(dir, "a.vmm"),
		VsockSocket: filepath.Join(dir, "a.vsock"),
		KernelPath:  kern,
		CPUs:        1,
		MemoryBytes: 512 << 20,
		Tools: microvm.DiskVerity{
			Path:       tools,
			RootHash:   strings.Repeat("d", 64),
			DataBlocks: 8,
		},
		VMMVerify: &supply.VerifiedSpec{
			Name:   "VMM",
			SHA256: testSHA256Hex([]byte("vmm-bin")),
			Size:   int64(len("vmm-bin")),
		},
		KernelVerify: &supply.VerifiedSpec{
			Name:   "guest kernel",
			SHA256: testSHA256Hex([]byte("kern-bin")),
			Size:   int64(len("kern-bin")),
		},
	}
	prep, err := prepareVerifiedLaunch(cfg)
	if err != nil {
		t.Fatalf("prepareVerifiedLaunch: %v", err)
	}
	defer prep.Close()

	if !prep.cfg.SkipCHVLandlock {
		t.Fatal("expected SkipCHVLandlock=true when kernel uses sealed memfd")
	}
	argv, err := BuildArgv(prep.cfg)
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if slices.Contains(argv, "--landlock") {
		t.Fatalf("expected --landlock omitted for memfd kernel, got %q", argv)
	}
	if !slices.Contains(argv, "/proc/self/fd/4") {
		t.Fatalf("expected --kernel /proc/self/fd/4 in argv: %q", argv)
	}
	js := prep.buildJailSpec(argv, SandboxOptions{ExecHelper: "/usr/local/bin/helper"})
	if len(js.Files) != 3 {
		t.Fatalf("jail.Spec.Files = %d, want 3 (vmm, kernel, tools)", len(js.Files))
	}
	if len(js.Rules) == 0 {
		t.Fatal("expected explicit jail.Spec.Rules when ExecHelper is set on memfd kernel path")
	}

	// Agy #3: explicit Landlock rules must also be layered when ExecHelper is empty
	// (internal/jail resolves os.Executable() automatically).
	jsNoHelper := prep.buildJailSpec(argv, SandboxOptions{})
	if len(jsNoHelper.Rules) == 0 {
		t.Fatal("expected explicit jail.Spec.Rules even when ExecHelper is empty on memfd kernel path")
	}
}

// TestLiveP42VerifiedBoot runs a live Cloud Hypervisor v55.0 + Kata 6.18.62
// boot proof against an isolated temporary H9 artefact store on a KVM host.
// Skipped unless P42_LIVE_E2E=1 is set along with P42_LIVE_RUNTIME_DIR and
// P42_LIVE_HELPER_BIN.
func TestLiveP42VerifiedBoot(t *testing.T) {
	if os.Getenv("P42_LIVE_E2E") != "1" {
		t.Skip("set P42_LIVE_E2E=1 on a KVM host to run live P4.2 verified-boot proof")
	}
	rtDir := os.Getenv("P42_LIVE_RUNTIME_DIR")
	helperBin := os.Getenv("P42_LIVE_HELPER_BIN")
	if rtDir == "" || helperBin == "" {
		t.Fatal("P42_LIVE_RUNTIME_DIR and P42_LIVE_HELPER_BIN are required")
	}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatalf("bwrap required for live jail proof: %v", err)
	}

	readFile := func(name string) []byte {
		b, rerr := os.ReadFile(filepath.Join(rtDir, name))
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		return b
	}
	vmmBytes := readFile("cloud-hypervisor")
	remBytes := readFile("ch-remote")
	kernBytes := readFile("vmlinux")
	toolsBytes := readFile("tools.erofs")
	var toolsRec microvm.ToolsRecord
	if err := json.Unmarshal(readFile("tools.erofs.json"), &toolsRec); err != nil {
		t.Fatalf("decode tools.erofs.json: %v", err)
	}

	stageLiveStore := func(t *testing.T) RuntimeBundle {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
		if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(paths.ArtefactsRuntimeDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		put := func(kind, name string, data []byte, mode os.FileMode, tryVerity bool) api.RuntimeAsset {
			h := testSHA256Hex(data)
			dst := paths.ArtefactFile(h)
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if tryVerity {
				_, verr := supply.EnableFSVerity(dst, mode)
				if verr != nil && !errors.Is(verr, supply.ErrFSVerityUnsupported) {
					t.Fatalf("EnableFSVerity(%s): %v", name, verr)
				}
			} else if err := os.Chmod(dst, mode); err != nil {
				t.Fatal(err)
			}
			return api.RuntimeAsset{
				Kind:     kind,
				Name:     name,
				Arch:     runtime.GOARCH,
				SHA256:   h,
				FSVerity: supply.FSVerityDigestBytes(data),
				Size:     int64(len(data)),
			}
		}
		vmm := put("vmm", "cloud-hypervisor", vmmBytes, 0o555, true)
		rem := put("vmm", "ch-remote", remBytes, 0o555, true)
		kern := put("kernel", "guest", kernBytes, 0o444, true)
		tools := put("tools", "tools", toolsBytes, 0o444, false)
		tools.RootHash = toolsRec.RootHash
		tools.DataBlocks = toolsRec.DataBlocks
		tools.Salt = microvm.ZeroSaltHex

		doc, _ := json.Marshal(api.StoredRuntimeLabel{
			Runtime: "p42-live",
			Items:   []api.RuntimeAsset{vmm, rem, kern, tools},
		})
		if err := os.WriteFile(paths.RuntimeLabelFile("p42-live"), doc, 0o600); err != nil {
			t.Fatal(err)
		}
		b, rerr := ResolveRuntimeBundle("p42-live")
		if rerr != nil {
			t.Fatalf("ResolveRuntimeBundle: %v", rerr)
		}
		return b
	}

	waitBoot := func(t *testing.T, sb *Sandbox) {
		t.Helper()
		done := make(chan struct{})
		var exitCode int
		var exitErr error
		go func() {
			ex := sb.Wait()
			exitCode, exitErr = ex.Code, ex.Err
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = sb.Kill()
			t.Fatalf("live CHV boot timed out; stderr:\n%s", sb.Stderr())
		}
		out := sb.Stderr()
		if exitCode != 0 || exitErr != nil {
			t.Fatalf("live CHV exit code=%d err=%v; stderr:\n%s", exitCode, exitErr, out)
		}
		for _, want := range []string{
			"device-mapper: ioctl: dm-0 (tools) is ready",
			"Run /init as init process",
			"wall-init:",
			"reboot: Power down",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("live CHV output missing %q:\n%s", want, out)
			}
		}
	}

	t.Run("sealed memfd path inside bwrap and jail-exec survives post-verify overwrite", func(t *testing.T) {
		bundle := stageLiveStore(t)
		origOpen := openVerifiedFile
		t.Cleanup(func() { openVerifiedFile = origOpen })
		openVerifiedFile = func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error) {
			vf, err := origOpen(path, spec)
			if err != nil {
				return nil, err
			}
			// Corrupt and replace the store file between verify and execve.
			_ = os.Chmod(path, 0o700)
			_ = os.WriteFile(path, []byte("CORRUPTED-AFTER-VERIFY"), 0o700)
			return vf, nil
		}

		sockDir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:       bundle.VMM,
				CHRemotePath:  bundle.CHRemote,
				APISocket:     filepath.Join(sockDir, "m.vmm"),
				VsockSocket:   filepath.Join(sockDir, "m.vsock"),
				KernelPath:    bundle.Kernel,
				CPUs:          1,
				MemoryBytes:   256 << 20,
				Tools:         bundle.Tools,
				SerialConsole: true,
				InitArgs:      []string{"wall-init", "--self-test"},
				VMMVerify:     bundle.VMMVerify,
				KernelVerify:  bundle.KernelVerify,
				PassDiskFDs:   true,
			},
			BwrapPath:  bwrapPath,
			ExecHelper: helperBin,
			SkipVsock:  true,
		})
		if _, err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start (live memfd + bwrap + jail-exec): %v", err)
		}
		defer func() { _ = sb.Destroy() }()
		waitBoot(t, sb)
		vm, km := sb.VerifyModes()
		if vm != supply.VerifySealedMemfd || km != supply.VerifySealedMemfd {
			t.Fatalf("VerifyModes = (%s, %s), want (memfd, memfd)", vm, km)
		}
	})

	t.Run("fs-verity descriptor path inside bwrap with CHV --landlock survives rename", func(t *testing.T) {
		bundle := stageLiveStore(t)
		origOpen := openVerifiedFile
		t.Cleanup(func() { openVerifiedFile = origOpen })
		openVerifiedFile = func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error) {
			f, err := supply.OpenReadOnlyNoFollow(path)
			if err != nil {
				return nil, err
			}
			// Rename a corrupted replacement over path immediately after open.
			swap := path + ".swap"
			_ = os.WriteFile(swap, []byte("RENAMED-CORRUPTION"), 0o555)
			_ = os.Rename(swap, path)
			return &supply.VerifiedFile{
				File:   f,
				Mode:   supply.VerifyFSVerity,
				Digest: spec.FSVerity,
				Size:   spec.Size,
			}, nil
		}

		sockDir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:       bundle.VMM,
				CHRemotePath:  bundle.CHRemote,
				APISocket:     filepath.Join(sockDir, "fv.vmm"),
				VsockSocket:   filepath.Join(sockDir, "fv.vsock"),
				KernelPath:    bundle.Kernel,
				CPUs:          1,
				MemoryBytes:   256 << 20,
				Tools:         bundle.Tools,
				SerialConsole: true,
				InitArgs:      []string{"wall-init", "--self-test"},
				VMMVerify:     bundle.VMMVerify,
				KernelVerify:  bundle.KernelVerify,
				PassDiskFDs:   true,
			},
			BwrapPath:  bwrapPath,
			ExecHelper: helperBin,
			SkipVsock:  true,
		})
		if _, err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start (live fs-verity descriptor + bwrap + CHV --landlock): %v", err)
		}
		defer func() { _ = sb.Destroy() }()
		waitBoot(t, sb)
		vm, km := sb.VerifyModes()
		if vm != supply.VerifyFSVerity || km != supply.VerifyFSVerity {
			t.Fatalf("VerifyModes = (%s, %s), want (fsverity, fsverity)", vm, km)
		}
	})

	t.Run("tampered store VMM fails closed with digest_mismatch", func(t *testing.T) {
		bundle := stageLiveStore(t)
		_ = os.Chmod(bundle.VMM, 0o700)
		if err := os.WriteFile(bundle.VMM, []byte("TAMPERED-VMM"), 0o555); err != nil {
			t.Fatal(err)
		}
		vmmSpec := *bundle.VMMVerify
		vmmSpec.HostName = "my-vps"

		sockDir := shortSockDir(t)
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				VMMPath:       bundle.VMM,
				CHRemotePath:  bundle.CHRemote,
				APISocket:     filepath.Join(sockDir, "bad.vmm"),
				VsockSocket:   filepath.Join(sockDir, "bad.vsock"),
				KernelPath:    bundle.Kernel,
				CPUs:          1,
				MemoryBytes:   256 << 20,
				Tools:         bundle.Tools,
				SerialConsole: true,
				InitArgs:      []string{"wall-init", "--self-test"},
				VMMVerify:     &vmmSpec,
				KernelVerify:  bundle.KernelVerify,
				PassDiskFDs:   true,
			},
			BwrapPath:  bwrapPath,
			ExecHelper: helperBin,
			SkipVsock:  true,
		})
		_, err := sb.Start(context.Background())
		if !supply.IsDigestMismatch(err) {
			t.Fatalf("Start tampered VMM = %v, want DigestMismatchError", err)
		}
	})
}
