//go:build linux

package guest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
)

func mkdirMount(dir string) error {
	//nolint:gosec // G301: guest root mountpoint dirs require 0755 traversal by non-root agent uid
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return nil
}

// microVMSysDir returns the root-only (0:0 0700) parent directory under /run
// that holds the raw session disk mount and the overlay upper/work dirs so
// uid 1000 (agent) cannot traverse or tamper with them.
func microVMSysDir() string { return filepath.Join("/run", brand.Name, "sys") }

func setupMicroVMRoot(cfg vmBootConfig) (vmMountState, error) {
	var state vmMountState
	// Ensure private mount propagation so MS_MOVE and pivot_root never fail with EINVAL.
	_ = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	if _, statErr := os.Stat("/dev/dm-1"); statErr != nil {
		if os.IsNotExist(statErr) {
			return state, nil
		}
		return state, fmt.Errorf("stat /dev/dm-1: %w", statErr)
	}
	if err := unix.Mount("/dev/dm-1", "/mnt/image", "ext4", unix.MS_RDONLY, ""); err != nil {
		return state, fmt.Errorf("mount verified rootfs /dev/dm-1: %w", err)
	}

	serials := blockDisksBySerial()
	sessionDev := serials["session"]
	if sessionDev == "" && isSafeVirtioBlockName(cfg.SessionDev) {
		if _, err := os.Stat("/dev/" + cfg.SessionDev); err == nil {
			sessionDev = cfg.SessionDev
		}
	}
	sessMount, err := mountMicroVMSessionDisk(sessionDev)
	if err != nil {
		return state, err
	}
	state.sessionMount = sessMount

	upperDir, err := mountOverlayAndTools(cfg.KeepSystem, sessMount)
	if err != nil {
		return state, err
	}
	state.overlayUpper = upperDir
	agentsDev := serials["agents"]
	if agentsDev == "" && isSafeVirtioBlockName(cfg.AgentsDev) {
		if _, err := os.Stat("/dev/" + cfg.AgentsDev); err == nil {
			agentsDev = cfg.AgentsDev
		}
	}
	if agentsDev != "" {
		if err := mountAgentsDisk("/dev/"+agentsDev, "/mnt/agents", "/mnt/root/opt/agents"); err != nil {
			return state, err
		}
	}
	stateMounts, err := mountGuestHomeAndWork(cfg, sessMount)
	if err != nil {
		return state, err
	}
	state.stateMounts = stateMounts
	state.homeMount = cfg.guestHome()
	state.workMount = cfg.workspaceGuest()

	if err := finishPivotRoot(); err != nil {
		return state, err
	}
	_ = os.Setenv(brand.Env("GUEST_HELPER"), filepath.Join("/run", brand.Name, "tools", "init"))
	state.hasUserRoot = true
	return state, nil
}

func mountMicroVMSessionDisk(devName string) (string, error) {
	if devName == "" {
		return "", nil
	}
	sysDir := microVMSysDir()
	if err := chownMicroVMDir(sysDir, 0, 0, 0o700); err != nil {
		return "", fmt.Errorf("create microvm sys dir: %w", err)
	}
	sessMount := filepath.Join(sysDir, "session")
	if err := chownMicroVMDir(sessMount, 0, 0, 0o700); err != nil {
		return "", fmt.Errorf("create session mount dir: %w", err)
	}
	if err := unix.Mount("/dev/"+devName, sessMount, "ext4", unix.MS_NODEV|unix.MS_NOSUID, ""); err != nil {
		return "", fmt.Errorf("mount session disk /dev/%s: %w", devName, err)
	}
	// EnsureSessionDisk formats the ext4 root with root_owner=1000:1000, so
	// lock down the mounted filesystem root to 0:0 0700 after mount succeeds;
	// /work and StateDirs are chowned 1000:1000 individually before binding.
	if err := os.Chown(sessMount, 0, 0); err != nil {
		return "", fmt.Errorf("chown mounted session disk: %w", err)
	}
	//nolint:gosec // G302: sessMount is a root-only directory requiring 0700 traversal by PID 1
	if err := os.Chmod(sessMount, 0o700); err != nil {
		return "", fmt.Errorf("chmod mounted session disk: %w", err)
	}
	return sessMount, nil
}

func mountOverlayAndTools(keepSystem bool, sessMount string) (string, error) {
	sysDir := microVMSysDir()
	if err := chownMicroVMDir(sysDir, 0, 0, 0o700); err != nil {
		return "", fmt.Errorf("create microvm sys dir: %w", err)
	}
	overlayBase := filepath.Join(sysDir, "overlay")
	if keepSystem {
		if sessMount == "" {
			return "", errors.New("--keep-system requires a writable session disk. Try: attach a session disk")
		}
		overlayBase = filepath.Join(sessMount, "overlay")
	}
	if err := chownMicroVMDir(overlayBase, 0, 0, 0o700); err != nil {
		return "", fmt.Errorf("create overlay base dir: %w", err)
	}
	upperDir := filepath.Join(overlayBase, "upper")
	workDir := filepath.Join(overlayBase, "work")
	// upperDir becomes "/" in the merged overlay (so 0755 keeps "/" traversable)
	// while overlayBase, sysDir and sessMount are all 0:0 0700 to block uid 1000.
	if err := chownMicroVMDir(upperDir, 0, 0, 0o755); err != nil {
		return "", fmt.Errorf("create overlay upper dir: %w", err)
	}
	if err := chownMicroVMDir(workDir, 0, 0, 0o700); err != nil {
		return "", fmt.Errorf("create overlay work dir: %w", err)
	}
	ovOpts := fmt.Sprintf("lowerdir=/mnt/image,upperdir=%s,workdir=%s", upperDir, workDir)
	if err := unix.Mount("overlay", "/mnt/root", "overlay", 0, ovOpts); err != nil {
		return "", fmt.Errorf("mount overlay root: %w", err)
	}
	toolsMount := filepath.Join("/run", brand.Name, "tools")
	if err := mkdirMount(toolsMount); err != nil {
		return "", err
	}
	if err := unix.Mount("/", toolsMount, "", unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
		return "", fmt.Errorf("bind tools root: %w", err)
	}
	_ = unix.Mount("", toolsMount, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, "")
	return upperDir, nil
}

func mountGuestHomeAndWork(cfg vmBootConfig, sessMount string) ([]string, error) {
	// Move /tmp and mount /var/tmp BEFORE mounting guestHome and wsGuest so
	// mirrored laptop paths under /tmp/... or /var/tmp/... are never hidden by
	// a later mount over /tmp or /var/tmp.
	if err := mkdirMount("/mnt/root/tmp"); err != nil {
		return nil, err
	}
	if err := unix.Mount("/tmp", "/mnt/root/tmp", "", unix.MS_MOVE, ""); err != nil {
		return nil, fmt.Errorf("move /tmp into new root: %w", err)
	}
	if err := mkdirMount("/mnt/root/var/tmp"); err == nil {
		_ = unix.Mount("tmpfs", "/mnt/root/var/tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777")
	}

	// Fresh tmpfs for guest HOME on every start (even under --keep-system)
	// so ~/.bashrc and login scripts never persist across stops (question 8).
	guestHome := cfg.guestHome()
	wsGuest := cfg.workspaceGuest()
	homeTarget := filepath.Join("/mnt/root", filepath.FromSlash(strings.TrimPrefix(guestHome, "/")))
	if err := mkdirMount(homeTarget); err != nil {
		return nil, err
	}
	homeOpts := fmt.Sprintf("mode=0700,uid=%d,gid=%d", GuestAgentUID, GuestAgentGID)
	if err := unix.Mount("tmpfs", homeTarget, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, homeOpts); err != nil {
		return nil, fmt.Errorf("mount fresh %s tmpfs: %w", guestHome, err)
	}
	var stateMounts []string
	if sessMount != "" {
		workTarget := filepath.Join("/mnt/root", filepath.FromSlash(strings.TrimPrefix(wsGuest, "/")))
		var err error
		if stateMounts, err = bindSessionPaths(sessMount, workTarget, homeTarget, guestHome); err != nil {
			return nil, err
		}
	}
	if cfg.Docker {
		if err := mountDockerDataRoot(sessMount, "/mnt/root/var/lib/docker"); err != nil {
			return nil, err
		}
		stateMounts = append(stateMounts, defaultDockerDataRoot)
	}
	return stateMounts, nil
}

// mountDockerDataRoot mounts a non-overlay filesystem at /var/lib/docker so
// dockerd's overlay2 storage driver never nests overlayfs on top of overlayfs.
func mountDockerDataRoot(sessMount, target string) error {
	if err := chownMicroVMDir(target, 0, 0, 0o700); err != nil {
		return fmt.Errorf("create docker data root %s: %w", target, err)
	}
	if sessMount != "" {
		src := filepath.Join(sessMount, "docker")
		if err := chownMicroVMDir(src, 0, 0, 0o700); err != nil {
			return fmt.Errorf("create session docker dir: %w", err)
		}
		if err := unix.Mount(src, target, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind session docker data root: %w", err)
		}
		return nil
	}
	if err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0700,uid=0,gid=0"); err != nil {
		return fmt.Errorf("mount tmpfs docker data root: %w", err)
	}
	return nil
}

func finishPivotRoot() error {
	for _, dir := range []string{"dev", "proc", "sys", "run"} {
		dst := filepath.Join("/mnt/root", dir)
		_ = mkdirMount(dst)
		if err := unix.Mount("/"+dir, dst, "", unix.MS_MOVE, ""); err != nil {
			return fmt.Errorf("move /%s into new root: %w", dir, err)
		}
	}
	oldRoot := "/mnt/root/mnt/oldroot"
	if err := mkdirMount(oldRoot); err != nil {
		return err
	}
	if err := unix.PivotRoot("/mnt/root", oldRoot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}
	_ = unix.Unmount("/mnt/oldroot", unix.MNT_DETACH)
	_ = os.Remove("/mnt/oldroot")
	return nil
}

func bindSessionPaths(sessMount, workTarget, homeTarget, guestHome string) ([]string, error) {
	workSrc := filepath.Join(sessMount, "work")
	if err := mkdirMount(workSrc); err != nil {
		return nil, err
	}
	if needWorkChown(workSrc) {
		chownPathForAgent(workSrc, "")
	}
	if err := chownPathFn(workSrc, GuestAgentUID, GuestAgentGID); err != nil {
		return nil, fmt.Errorf("chown session workspace %s: %w", workSrc, err)
	}
	if rel, ok := strings.CutPrefix(workTarget, homeTarget+"/"); ok {
		if err := mkdirAllChowned(homeTarget, rel, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
			return nil, err
		}
	} else if err := mkdirMount(workTarget); err != nil {
		return nil, err
	}
	if err := unix.Mount(workSrc, workTarget, "", unix.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("bind session workspace %s: %w", workTarget, err)
	}

	stateRoot := filepath.Join(sessMount, "state")
	if err := chownMicroVMDir(stateRoot, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
		return nil, fmt.Errorf("create session state dir: %w", err)
	}
	var mounted []string
	for _, rel := range allAgentStateDirs() {
		src := filepath.Join(stateRoot, filepath.FromSlash(rel))
		if err := mkdirAllChowned(stateRoot, rel, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
			return mounted, fmt.Errorf("create state dir %s: %w", rel, err)
		}
		if needWorkChown(src) {
			chownPathForAgent(src, "")
		}
		dst := filepath.Join(homeTarget, filepath.FromSlash(rel))
		if err := mkdirAllChowned(homeTarget, rel, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
			return mounted, fmt.Errorf("create home state dir %s: %w", rel, err)
		}
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return mounted, fmt.Errorf("bind state dir %s: %w", rel, err)
		}
		mounted = append(mounted, filepath.Join(guestHome, filepath.FromSlash(rel)))
	}
	return mounted, nil
}

func needWorkChown(workSrc string) bool {
	var st unix.Stat_t
	if err := unix.Lstat(workSrc, &st); err != nil {
		return false
	}
	if st.Uid != GuestAgentUID || st.Gid != GuestAgentGID {
		return true
	}
	// Check immediate children in case mkfs.ext4 -d preserved a non-1000 host UID.
	entries, err := os.ReadDir(workSrc)
	if err != nil {
		return false
	}
	for _, e := range entries {
		var cst unix.Stat_t
		if unix.Lstat(filepath.Join(workSrc, e.Name()), &cst) == nil && (cst.Uid != GuestAgentUID || cst.Gid != GuestAgentGID) {
			return true
		}
	}
	return false
}

func mkdirAllChowned(base, rel string, uid, gid int, mode os.FileMode) error {
	root, err := os.OpenRoot(base)
	if err != nil {
		return fmt.Errorf("open base dir %s: %w", base, err)
	}
	defer func() { _ = root.Close() }()
	return mkdirAllInRoot(root, filepath.ToSlash(rel), mode, func(r *os.Root, segRel string, _ bool) error {
		return chownRootDirNoFollow(r, segRel, uid, gid)
	})
}

func mountAgentsDisk(devPath, stageDir, targetDir string) error {
	flags := uintptr(unix.MS_RDONLY | unix.MS_NODEV | unix.MS_NOSUID)
	if err := unix.Mount(devPath, stageDir, "erofs", flags, ""); err != nil {
		if err2 := unix.Mount(devPath, stageDir, "ext4", flags, ""); err2 != nil {
			return fmt.Errorf("mount agents disk %s: erofs=%w; ext4=%w", devPath, err, err2)
		}
	}
	if err := mkdirMount(targetDir); err != nil {
		return err
	}
	if err := unix.Mount(stageDir, targetDir, "", unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("bind agents disk to %s: %w", targetDir, err)
	}
	if err := unix.Mount("", targetDir, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID, ""); err != nil {
		return fmt.Errorf("remount agents disk ro: %w", err)
	}
	return nil
}

func blockDisksBySerial() map[string]string {
	out := map[string]string{}
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "vd") {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/sys/block", name, "serial"))
		if err != nil {
			continue
		}
		serial := strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
		if serial != "" {
			out[serial] = name
		}
	}
	return out
}
