package chv

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestBuildRestoreArgvAndJailSpec(t *testing.T) {
	cfg := VMConfig{
		VMMPath:         "/var/lib/runtime/cloud-hypervisor",
		CHRemotePath:    "/var/lib/runtime/ch-remote",
		APISocket:       "/run/user/1000/v/sess1.vmm",
		VsockSocket:     "/run/user/1000/v/sess1.vsock",
		KernelPath:      "/var/lib/runtime/vmlinux",
		CPUs:            2,
		MemoryBytes:     1 << 30,
		Tools:           microvm.DiskVerity{Path: "/var/lib/runtime/tools.erofs", RootHash: strings.Repeat("a", 64), DataBlocks: 64},
		SessionDiskPath: "/var/lib/sessions/sess1/disk.img",
		RestoreDir:      "/var/lib/sessions/sess1/memory",
	}

	got, err := BuildRestoreArgv(cfg)
	if err != nil {
		t.Fatalf("BuildRestoreArgv: %v", err)
	}
	want := []string{
		"--api-socket", "path=/run/user/1000/v/sess1.vmm",
		"--restore", "source_url=file:///var/lib/sessions/sess1/memory,memory_restore_mode=copyonwrite,resume=true",
		"--seccomp", "true",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("BuildRestoreArgv = %q, want %q", got, want)
	}
	if slices.Contains(got, "--landlock") || slices.Contains(got, "--landlock-rules") {
		t.Fatalf("restore argv must not pass CHV --landlock flags (clap requires --kernel): %q", got)
	}

	// Missing or unsafe RestoreDir must fail with Try hint.
	bad := cfg
	bad.RestoreDir = ""
	if _, err := BuildRestoreArgv(bad); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Errorf("empty RestoreDir err = %v, want Try hint", err)
	}
	bad.RestoreDir = "/tmp/a,b"
	if _, err := BuildRestoreArgv(bad); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Errorf("comma RestoreDir err = %v, want Try hint", err)
	}

	// Normal BuildArgv includes --landlock-rules for session dir unless SkipCHVLandlock is set.
	argv, err := BuildArgv(cfg)
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	wantRule := "path=/var/lib/sessions/sess1,access=rw"
	if !slices.Contains(argv, "--landlock-rules") || !slices.Contains(argv, wantRule) {
		t.Fatalf("BuildArgv missing --landlock-rules %q: %q", wantRule, argv)
	}
	skipCfg := cfg
	skipCfg.SkipCHVLandlock = true
	argvSkip, err := BuildArgv(skipCfg)
	if err != nil {
		t.Fatalf("BuildArgv(SkipCHVLandlock): %v", err)
	}
	if slices.Contains(argvSkip, "--landlock") || slices.Contains(argvSkip, "--landlock-rules") {
		t.Fatalf("BuildArgv(SkipCHVLandlock) should omit landlock flags: %q", argvSkip)
	}

	// Jail spec includes RestoreDir writable.
	spec := VMMJailSpec(cfg, cfg.VMMPath, got)
	foundRestore := false
	for _, b := range spec.Binds {
		if b.Src == cfg.RestoreDir && b.Mode == jail.BindRW {
			foundRestore = true
			break
		}
	}
	if !foundRestore {
		t.Fatalf("VMMJailSpec missing writable bind for RestoreDir %q: %+v", cfg.RestoreDir, spec.Binds)
	}
}

func TestSandboxPauseAndSnapshotAndRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX shell fake ch-remote runs on Linux")
	}

	t.Run("happy path tightens permissions and shutdown-vmm exits", func(t *testing.T) {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "remote.log")
		shutdownFlag := filepath.Join(dir, "shutdown.flag")
		fakeRemote := filepath.Join(dir, "ch-remote")
		script := `#!/bin/sh
echo "$*" >> ` + logFile + `
cmd="$3"
case "$cmd" in
  pause) exit 0 ;;
  snapshot)
    url="$4"
    dest="${url#file://}"
    printf '{}' > "$dest/config.json"
    printf '{}' > "$dest/state.json"
    printf 'ram' > "$dest/memory-ranges"
    chmod 0644 "$dest/config.json" "$dest/state.json" "$dest/memory-ranges"
    exit 0
    ;;
  shutdown-vmm)
    : > ` + shutdownFlag + `
    exit 0
    ;;
  *) exit 1 ;;
esac
`
		if err := os.WriteFile(fakeRemote, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				CHRemotePath: fakeRemote,
				APISocket:    filepath.Join(dir, "vm.vmm"),
			},
		})

		dest := filepath.Join(dir, "snap")
		if err := sb.PauseAndSnapshot(context.Background(), dest); err != nil {
			t.Fatalf("PauseAndSnapshot: %v", err)
		}
		for _, name := range []string{"config.json", "state.json", "memory-ranges"} {
			fi, err := os.Stat(filepath.Join(dest, name))
			if err != nil {
				t.Fatalf("stat %s: %v", name, err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %o, want 0600", name, fi.Mode().Perm())
			}
		}

		// Attach a live child process that exits when fake ch-remote runs shutdown-vmm.
		cmd := exec.Command("sh", "-c", `while [ ! -f "$1" ]; do sleep 0.02; done`, "_", shutdownFlag)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start fake child: %v", err)
		}
		sb.proc.Attach(cmd, nil)
		if err := sb.ShutdownVMM(context.Background()); err != nil {
			t.Fatalf("ShutdownVMM: %v", err)
		}
		calls, _ := os.ReadFile(logFile)
		for _, want := range []string{" pause", " snapshot file://" + dest, " shutdown-vmm"} {
			if !strings.Contains(string(calls), want) {
				t.Errorf("ch-remote log missing %q:\n%s", want, calls)
			}
		}
	})

	t.Run("snapshot failure calls resume rollback", func(t *testing.T) {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "remote.log")
		fakeRemote := filepath.Join(dir, "ch-remote")
		script := `#!/bin/sh
echo "$*" >> ` + logFile + `
cmd="$3"
case "$cmd" in
  pause) exit 0 ;;
  snapshot) echo "disk full" >&2; exit 1 ;;
  resume) exit 0 ;;
  *) exit 1 ;;
esac
`
		if err := os.WriteFile(fakeRemote, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				CHRemotePath: fakeRemote,
				APISocket:    filepath.Join(dir, "vm.vmm"),
			},
		})
		err := sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "snap"))
		if err == nil {
			t.Fatal("expected error from failing snapshot")
		}
		calls, _ := os.ReadFile(logFile)
		if !strings.Contains(string(calls), " resume") {
			t.Fatalf("expected rollback resume call on snapshot failure, got:\n%s", calls)
		}
	})

	t.Run("tighten perms failure calls resume rollback", func(t *testing.T) {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "remote.log")
		fakeRemote := filepath.Join(dir, "ch-remote")
		script := `#!/bin/sh
echo "$*" >> ` + logFile + `
cmd="$3"
case "$cmd" in
  pause) exit 0 ;;
  snapshot)
    dest="${4#file://}"
    ln -s /nonexistent-target-for-chmod-error "$dest/dangling"
    exit 0 ;;
  resume) exit 0 ;;
  *) exit 1 ;;
esac
`
		if err := os.WriteFile(fakeRemote, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				CHRemotePath: fakeRemote,
				APISocket:    filepath.Join(dir, "vm.vmm"),
			},
		})
		if err := sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "snap")); err == nil {
			t.Fatal("expected error when tightenSnapshotPerms fails")
		}
		calls, _ := os.ReadFile(logFile)
		if !strings.Contains(string(calls), " resume") {
			t.Fatalf("expected rollback resume call on tightenSnapshotPerms failure, got:\n%s", calls)
		}
	})

	t.Run("resume rollback failure is joined with snapshot error", func(t *testing.T) {
		dir := t.TempDir()
		fakeRemote := filepath.Join(dir, "ch-remote")
		script := `#!/bin/sh
cmd="$3"
case "$cmd" in
  pause) exit 0 ;;
  snapshot) echo "disk full" >&2; exit 1 ;;
  resume) echo "vmm wedged" >&2; exit 1 ;;
  *) exit 1 ;;
esac
`
		if err := os.WriteFile(fakeRemote, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		sb := NewSandbox(SandboxOptions{
			Config: VMConfig{
				CHRemotePath: fakeRemote,
				APISocket:    filepath.Join(dir, "vm.vmm"),
			},
		})
		err := sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "snap"))
		if err == nil {
			t.Fatal("expected error from failing snapshot and resume")
		}
		msg := err.Error()
		if !strings.Contains(msg, "disk full") || !strings.Contains(msg, "resume VM after snapshot failure") || !strings.Contains(msg, "vmm wedged") {
			t.Fatalf("PauseAndSnapshot err = %q, want both snapshot and rollback resume errors", msg)
		}
	})
}

func TestPrepareVerifiedLaunchRestoreSkipsKernelAndKeepsDiskFDs(t *testing.T) {
	dir := t.TempDir()
	vmmPath := filepath.Join(dir, "cloud-hypervisor")
	kernPath := filepath.Join(dir, "vmlinux")
	toolsPath := filepath.Join(dir, "tools.erofs")
	imgPath := filepath.Join(dir, "rootfs.img")
	agentsPath := filepath.Join(dir, "agents.erofs")
	for _, p := range []string{vmmPath, kernPath, toolsPath, imgPath, agentsPath} {
		if err := os.WriteFile(p, []byte("test-data-"+filepath.Base(p)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origVerify := openVerifiedFile
	t.Cleanup(func() { openVerifiedFile = origVerify })
	var verifiedPaths []string
	openVerifiedFile = func(p string, _ supply.VerifiedSpec) (*supply.VerifiedFile, error) {
		verifiedPaths = append(verifiedPaths, p)
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		return &supply.VerifiedFile{File: f, Mode: supply.VerifySealedMemfd}, nil
	}

	cfg := VMConfig{
		VMMPath:        vmmPath,
		KernelPath:     kernPath,
		Tools:          microvm.DiskVerity{Path: toolsPath, RootHash: strings.Repeat("a", 64), DataBlocks: 16},
		Image:          &microvm.DiskVerity{Path: imgPath, RootHash: strings.Repeat("b", 64), DataBlocks: 16},
		AgentsDiskPath: agentsPath,
		VMMVerify:      &supply.VerifiedSpec{Name: "VMM"},
		KernelVerify:   &supply.VerifiedSpec{Name: "guest kernel"},
		PassDiskFDs:    true,
		RestoreDir:     filepath.Join(dir, "memory"),
	}

	prep, err := prepareVerifiedLaunch(cfg)
	if err != nil {
		t.Fatalf("prepareVerifiedLaunch(restore): %v", err)
	}
	defer prep.Close()

	// Restore verifies the VMM binary but must NOT open/copy the ~39 MiB kernel.
	if !slices.Equal(verifiedPaths, []string{vmmPath}) {
		t.Fatalf("verified paths = %v, want only [%s]", verifiedPaths, vmmPath)
	}
	// Disk FDs must remain aligned at /proc/self/fd/5..7 matching memory/config.json.
	if prep.vmmExecPath != "/proc/self/fd/3" ||
		prep.cfg.KernelPath != "/proc/self/fd/4" ||
		prep.cfg.Tools.Path != "/proc/self/fd/5" ||
		prep.cfg.Image == nil || prep.cfg.Image.Path != "/proc/self/fd/6" ||
		prep.cfg.AgentsDiskPath != "/proc/self/fd/7" {
		t.Fatalf("FD alignment mismatch: vmm=%s kernel=%s tools=%s img=%+v agents=%s",
			prep.vmmExecPath, prep.cfg.KernelPath, prep.cfg.Tools.Path, prep.cfg.Image, prep.cfg.AgentsDiskPath)
	}
	if len(prep.files) != 5 {
		t.Fatalf("len(prep.files) = %d, want 5", len(prep.files))
	}
	if prep.files[1].Name() != os.DevNull {
		t.Fatalf("fd 4 placeholder = %q, want %q", prep.files[1].Name(), os.DevNull)
	}
	if !prep.cfg.SkipCHVLandlock || !prep.useJailRule {
		t.Fatalf("restore must use internal/jail Landlock: SkipCHVLandlock=%v useJailRule=%v", prep.cfg.SkipCHVLandlock, prep.useJailRule)
	}
}

func TestSandboxStartReportsEarlySignalAndExitCode(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX shell fake VMM runs on Linux")
	}

	for _, tc := range []struct {
		name   string
		script string
		want   string
	}{
		{
			name:   "silent SIGKILL reports signal killed",
			script: "#!/bin/sh\nkill -9 $$\n",
			want:   "signal killed",
		},
		{
			name:   "silent non-zero exit reports exit code",
			script: "#!/bin/sh\nexit 42\n",
			want:   "exit code 42",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			vmm := filepath.Join(dir, "fake-vmm.sh")
			if err := os.WriteFile(vmm, []byte(tc.script), 0o700); err != nil {
				t.Fatal(err)
			}
			sb := NewSandbox(SandboxOptions{
				Config: VMConfig{
					VMMPath:     vmm,
					APISocket:   filepath.Join(dir, "vm.vmm"),
					VsockSocket: filepath.Join(dir, "vm.vsock"),
					RestoreDir:  filepath.Join(dir, "memory"),
				},
				DisableJail:   true,
				BootTimeout:   5 * time.Second,
				VsockInterval: 20 * time.Millisecond,
			})
			_, err := sb.Start(context.Background())
			if err == nil {
				t.Fatal("expected Start error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Start err = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}
