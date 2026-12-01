package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
)

type callerIdentity struct {
	UID int
	GID int
}

type slotAccount struct {
	Name   string
	UID    int
	GID    int
	Groups []uint32
}

type vmmLaunchParams struct {
	Session    string
	Slot       slotAccount
	SlotIndex  int
	SlotsDir   string
	CallerGID  int
	Driver     string
	VMMPath    string
	KernelPath string
	ToolsPath  string
	ImagePath  string
	AgentsPath string
	VMsDir     string
	SessionDir string
	APISocket  string
	VsockSock  string
	DiskPath   string
	ConfigPath string
	CgroupPath string
	CgroupDev  uint64
	CgroupIno  uint64
	Req        startRequest
}

// runtimeOps isolates host OS operations (flock, UID lookup, process killing,
// cgroup checks, jailed VMM launch, chown, reflink copy) so unit tests can
// exercise every path, race and refusal without root privileges.
type runtimeOps interface {
	Flock(f *os.File, exclusive, nonBlocking bool) error
	Unlock(f *os.File) error
	FileDevIno(fi os.FileInfo) (dev, ino uint64, ok bool)
	StatDevIno(path string) (dev, ino uint64, ok bool)
	LookupSlot(name string) (slotAccount, error)
	BootID() string
	EnsureSubCgroup(slotName, sessionID string) (path string, dev, ino uint64, err error)
	CheckCgroupVacancy(cgroupPath string, wantDev, wantIno uint64) (vacant bool, reason string)
	RemoveCgroup(cgroupPath string, wantDev, wantIno uint64)
	KillSlotProcesses(slotName string, uid, gid int, cgroupPath string, cgroupDev, cgroupIno uint64) error
	StartJailedVMM(params vmmLaunchParams, lease *slotLease) (pid int, err error)
	ChownFile(f *os.File, uid, gid int) error
	CloneOrCopy(src, dst *os.File) error
	EnsureDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int) error
	DirFSync(root *os.Root)
}

func resolveCallerIdentity(cfg Config) (callerIdentity, error) {
	if cfg.CallerUID > 0 {
		gid := cfg.CallerGID
		if gid <= 0 {
			gid = cfg.CallerUID
		}
		return callerIdentity{UID: cfg.CallerUID, GID: gid}, nil
	}
	rawUID := strings.TrimSpace(os.Getenv("SUDO_UID"))
	if rawUID == "" {
		return callerIdentity{}, errors.New("missing SUDO_UID: launcher must be invoked via sudo by a non-root user")
	}
	uid, err := strconv.Atoi(rawUID)
	if err != nil || uid <= 0 {
		return callerIdentity{}, fmt.Errorf("refused invalid SUDO_UID %q", rawUID)
	}
	gid := 0
	if rawGID := strings.TrimSpace(os.Getenv("SUDO_GID")); rawGID != "" {
		g, gerr := strconv.Atoi(rawGID)
		if gerr != nil || g <= 0 {
			return callerIdentity{}, fmt.Errorf("refused invalid SUDO_GID %q", rawGID)
		}
		gid = g
	}
	if gid <= 0 {
		u, uerr := user.LookupId(strconv.Itoa(uid))
		if uerr != nil {
			return callerIdentity{}, fmt.Errorf("resolve caller group for uid %d: %w", uid, uerr)
		}
		g, gerr := strconv.Atoi(u.Gid)
		if gerr != nil || g <= 0 {
			return callerIdentity{}, fmt.Errorf("refused invalid caller primary gid %q", u.Gid)
		}
		gid = g
	}
	return callerIdentity{UID: uid, GID: gid}, nil
}

func sparseCopy(src, dst *os.File) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek source start: %w", err)
	}
	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek destination start: %w", err)
	}
	buf := make([]byte, 128<<10)
	var hole int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if allZero(chunk) {
				hole += int64(n)
			} else {
				if hole > 0 {
					if _, serr := dst.Seek(hole, io.SeekCurrent); serr != nil {
						return fmt.Errorf("seek sparse hole: %w", serr)
					}
					hole = 0
				}
				if _, werr := dst.Write(chunk); werr != nil {
					return fmt.Errorf("write copy chunk: %w", werr)
				}
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return fmt.Errorf("read source chunk: %w", rerr)
		}
	}
	if hole > 0 {
		cur, err := dst.Seek(0, io.SeekCurrent)
		if err != nil {
			return fmt.Errorf("seek destination end: %w", err)
		}
		if err := dst.Truncate(cur + hole); err != nil {
			return fmt.Errorf("truncate sparse tail: %w", err)
		}
	}
	return nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
