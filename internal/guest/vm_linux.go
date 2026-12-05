//go:build linux

package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
)

const vmVsockPort = 1024

// maybeRunMicroVM handles microvm PID 1 boot (--self-test or full overlay root
// + AF_VSOCK listener) when wall-init starts as /init (PID 1) inside a microvm
// without an inherited link socketpair on linkFD (fd 3). Container or OCI walls
// where wall-init runs as PID 1 (such as gVisor runsc or bwrap --as-pid-1)
// pass a socketpair on fd 3 and invoke the host helper binary, so they stay on
// the standard linkFD path.
// Returns (true, err) when it handled execution as a microvm init.
func maybeRunMicroVM(args []string) (bool, error) {
	arg0 := ""
	if len(os.Args) > 0 {
		arg0 = os.Args[0]
	}
	handled, selfTest := shouldRunMicroVM(os.Getpid(), arg0, args, isSocketFD(linkFD))
	if !handled {
		return false, nil
	}
	cfg, err := parseMicroVMFlags(args)
	if err != nil {
		vmLog("parse microvm flags failed: %v", err)
		shutdownMicroVM(microVMShutdownConfig{PowerOffReboot: cfg.PowerOffReboot})
		return true, err
	}
	cfg.SelfTest = selfTest
	return true, runMicroVMInit(cfg)
}

func shouldRunMicroVM(pid int, arg0 string, args []string, linkIsSocket bool) (handled, selfTest bool) {
	for _, a := range args {
		if a == "--self-test" {
			return true, true
		}
	}
	if pid != 1 || linkIsSocket {
		return false, false
	}
	if filepath.Base(arg0) != "init" {
		return false, false
	}
	return true, false
}

func isSocketFD(fd int) bool {
	_, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	return err == nil
}

type vmMountState struct {
	sessionMount string
	overlayUpper string
	homeMount    string
	workMount    string
	stateMounts  []string
	hasUserRoot  bool
}

func (m vmMountState) shutdownCfg(docker *dockerManager, powerOffReboot bool) microVMShutdownConfig {
	return microVMShutdownConfig{
		Docker:         docker,
		SessionMount:   m.sessionMount,
		HomeMount:      m.homeMount,
		WorkMount:      m.workMount,
		StateMounts:    m.stateMounts,
		PowerOffReboot: powerOffReboot,
	}
}

func runMicroVMInit(cfg vmBootConfig) error {
	if os.Getpid() == 1 {
		// Deliver SIGINT to PID 1 on Ctrl+Alt+Del (Firecracker SendCtrlAltDel)
		// instead of an immediate hard reboot so filesystems flush cleanly.
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_CAD_OFF)
	}
	if err := mountBasePseudoFS(cfg); err != nil {
		vmLog("mount pseudo fs failed: %v", err)
		shutdownMicroVM(microVMShutdownConfig{PowerOffReboot: cfg.PowerOffReboot})
		return err
	}
	if cfg.SelfTest {
		return runSelfTest(cfg)
	}

	mstate, err := setupMicroVMRoot(cfg)
	if err != nil {
		vmLog("setup root failed: %v", err)
		shutdownMicroVM(mstate.shutdownCfg(nil, cfg.PowerOffReboot))
		return err
	}
	_ = os.Setenv("HOME", cfg.guestHome())

	dockerGID, err := prepareMicroVMUserRoot(cfg, mstate)
	if err != nil {
		shutdownMicroVM(mstate.shutdownCfg(nil, cfg.PowerOffReboot))
		return err
	}

	runDir, agentCgroupDir, dockerMgr, err := startMicroVMRuntime(cfg, mstate, dockerGID)
	if err != nil {
		shutdownMicroVM(mstate.shutdownCfg(dockerMgr, cfg.PowerOffReboot))
		return err
	}
	ln, err := listenVsock(vmVsockPort)
	if err != nil {
		vmLog("listen vsock %d failed: %v", vmVsockPort, err)
		shutdownMicroVM(mstate.shutdownCfg(dockerMgr, cfg.PowerOffReboot))
		return err
	}
	defer ln.Close()

	powerCh, stopPower := startMicroVMPowerWatchers()
	defer stopPower()

	conn, err := acceptMicroVMVsock(ln, powerCh)
	if err != nil {
		vmLog("accept vsock failed: %v", err)
		shutdownMicroVM(mstate.shutdownCfg(dockerMgr, cfg.PowerOffReboot))
		return err
	}

	err = serveMicroVMConn(conn, ln, cfg, mstate, runDir, agentCgroupDir, dockerGID, dockerMgr, powerCh)
	shutdownMicroVM(mstate.shutdownCfg(dockerMgr, cfg.PowerOffReboot))
	return err
}

func prepareMicroVMUserRoot(cfg vmBootConfig, mstate vmMountState) (int, error) {
	var dockerGID int
	if mstate.hasUserRoot {
		var err error
		dockerGID, err = configureGuestEtc("/", cfg)
		if err != nil {
			vmLog("configure /etc failed: %v", err)
			return 0, err
		}
		if err := applyMicroVMSeedStage(mstate.sessionMount, cfg.workspaceGuest()); err != nil {
			vmLog("apply guest seed stage failed: %v", err)
			return 0, err
		}
	}
	_ = unix.Sethostname([]byte("sandbox"))

	if err := setupMicroVMNetwork(DefaultTransparentPort, cfg.Docker); err != nil {
		vmLog("setup network failed: %v", err)
		if mstate.hasUserRoot {
			return 0, err
		}
		_ = bringUpLoopback()
	}
	return dockerGID, nil
}

var (
	configureGuestCgroupsFn = configureGuestCgroups
	microVMRunDirFn         = func() string { return filepath.Join("/run", brand.Name) }
	findDockerdFn           = findDockerd
	startDockerActivatorFn  = startDockerActivator
)

func setupMicroVMCgroups(hasUserRoot bool) (string, error) {
	agentCgroupDir, cgErr := configureGuestCgroupsFn(defaultGuestCgroupRoot, "/proc/meminfo", os.Getpid())
	if cgErr != nil {
		vmLog("configure guest cgroups failed: %v", cgErr)
		if hasUserRoot {
			return "", fmt.Errorf("configure guest cgroups: %w", cgErr)
		}
	}
	return agentCgroupDir, nil
}

func startMicroVMRuntime(cfg vmBootConfig, mstate vmMountState, dockerGID int) (runDir, agentCgroupDir string, dockerMgr *dockerManager, err error) {
	agentCgroupDir, err = setupMicroVMCgroups(mstate.hasUserRoot)
	if err != nil {
		return "", "", nil, err
	}

	runDir = microVMRunDirFn()
	for _, d := range []struct {
		path string
		uid  int
		gid  int
		mode os.FileMode
	}{
		{runDir, 0, 0, 0o755},
		{filepath.Join(runDir, "hooks"), GuestHolderUID, GuestAgentGID, 0o750},
		{filepath.Join(runDir, "paste"), GuestAgentUID, GuestAgentGID, 0o700},
	} {
		if cerr := chownMicroVMDir(d.path, d.uid, d.gid, d.mode); cerr != nil {
			vmLog("prepare runtime dir %s failed: %v", d.path, cerr)
			if mstate.hasUserRoot {
				return "", "", nil, fmt.Errorf("prepare runtime dir %s: %w", d.path, cerr)
			}
		}
	}

	if cfg.Docker && findDockerdFn() != "" {
		dm, derr := startDockerActivatorFn(context.Background(), dockerOptions{
			DockerGID: dockerGID,
			ProxyURL:  "http://127.0.0.1:3128",
		})
		if derr != nil {
			vmLog("start docker activator failed: %v", derr)
			if mstate.hasUserRoot {
				return "", "", nil, fmt.Errorf("start docker activator: %w", derr)
			}
		} else {
			dockerMgr = dm
		}
	}
	return runDir, agentCgroupDir, dockerMgr, nil
}

func startMicroVMPowerWatchers() (<-chan struct{}, func()) {
	powerCh := make(chan struct{})
	var powerOnce sync.Once
	triggerPower := func() {
		powerOnce.Do(func() { close(powerCh) })
	}
	stopACPI := watchACPIPowerButton(triggerPower)
	stopInput := watchInputPowerButton(triggerPower)
	return powerCh, func() {
		stopInput()
		stopACPI()
	}
}

func acceptMicroVMVsock(ln *vsockListener, powerCh <-chan struct{}) (net.Conn, error) {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGPWR)
	defer signal.Stop(sigCh)

	accepted := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-powerCh:
			_ = ln.Close()
		case <-sigCh:
			_ = ln.Close()
		case <-accepted:
		}
	}()

	conn, err := ln.Accept()
	close(accepted)
	<-watchDone
	return conn, err
}

func serveMicroVMConn(conn net.Conn, ln *vsockListener, cfg vmBootConfig, mstate vmMountState, runDir, agentCgroupDir string, dockerGID int, dockerMgr *dockerManager, powerCh <-chan struct{}) error {
	doneRun := make(chan struct{})
	powerDone := make(chan struct{})
	go func() {
		defer close(powerDone)
		select {
		case <-powerCh:
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		case <-doneRun:
		}
	}()

	err := RunConnWithOptions(conn, runDir, RunOptions{
		Proxy:           true,
		DNS:             true,
		Transparent:     true,
		TransparentAddr: transparentListenAddr(cfg.Docker),
		MicroVM:         true,
		IsolatedPIDNS:   true,
		ReportMem:       true,
		AgentCgroupDir:  agentCgroupDir,
		Sudo:            cfg.Sudo,
		Docker:          cfg.Docker,
		DockerGID:       dockerGID,
		SessionMount:    mstate.sessionMount,
		OverlayUpper:    mstate.overlayUpper,
		GuestHome:       mstate.homeMount,
		AcceptNext:      ln.Accept,
		CloseAccept:     ln.Close,
		ExtraManaged:    dockerMgr.isManagedPID,
	})
	close(doneRun)
	<-powerDone
	return err
}

func runSelfTest(cfg vmBootConfig) error {
	pid := os.Getpid()
	mounts, _ := os.ReadFile("/proc/mounts")
	_, dm0Err := os.Stat("/sys/block/dm-0")
	hasDM0 := dm0Err == nil || strings.Contains(string(mounts), "/dev/dm-0") || strings.Contains(string(mounts), " erofs ")
	if pid == 1 && hasDM0 {
		vmLog("self-test ok")
	} else {
		vmLog("self-test failed: pid=%d dm0=%v", pid, hasDM0)
	}
	shutdownMicroVM(microVMShutdownConfig{PowerOffReboot: cfg.PowerOffReboot})
	return nil
}

func mountBasePseudoFS(cfg vmBootConfig) error {
	mounts := []struct {
		src, target, fstype string
		flags               uintptr
		data                string
	}{
		{"proc", "/proc", "proc", unix.MS_NOSUID | unix.MS_NOEXEC | unix.MS_NODEV, ""},
		{"sysfs", "/sys", "sysfs", unix.MS_NOSUID | unix.MS_NOEXEC | unix.MS_NODEV, ""},
		{"devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID, "mode=0755"},
		{"tmpfs", "/run", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV, "mode=0755"},
		{"tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV, "mode=1777"},
	}
	for _, m := range mounts {
		if err := unix.Mount(m.src, m.target, m.fstype, m.flags, m.data); err != nil && !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("mount %s on %s: %w", m.fstype, m.target, err)
		}
	}
	_ = mkdirMount("/dev/pts")
	if err := unix.Mount("devpts", "/dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "gid=5,mode=0620,ptmxmode=0666"); err != nil && !errors.Is(err, unix.EBUSY) {
		return fmt.Errorf("mount devpts: %w", err)
	}
	_ = mkdirMount("/dev/shm")
	_ = unix.Mount("tmpfs", "/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777")
	_ = mkdirMount("/sys/fs/cgroup")
	if err := unix.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, "nsdelegate,memory_recursiveprot"); err != nil && !errors.Is(err, unix.EBUSY) {
		_ = unix.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, "")
	}
	// Only expose /dev/fuse when sandbox.sudo or --docker is enabled (question 57).
	if !cfg.Sudo && !cfg.Docker {
		_ = os.Remove("/dev/fuse")
	}
	return nil
}

func bringUpLoopback() error { return bringUpInterface("lo") }

func vmLog(format string, args ...any) {
	msg := fmt.Sprintf("wall-init: "+format+"\n", args...)
	if f, err := os.OpenFile("/dev/console", os.O_WRONLY, 0); err == nil {
		_, _ = io.WriteString(f, msg)
		_ = f.Close()
		return
	}
	_, _ = io.WriteString(os.Stderr, msg)
}
