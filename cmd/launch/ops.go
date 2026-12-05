package main

import (
	"context"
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

type flockOps interface {
	Flock(f *os.File, exclusive, nonBlocking bool) error
	Unlock(f *os.File) error
}

type fileIdentityOps interface {
	FileDevIno(fi os.FileInfo) (dev, ino uint64, ok bool)
	StatDevIno(path string) (dev, ino uint64, ok bool)
}

type chownOps interface {
	ChownFile(f *os.File, uid, gid int) error
}

type dirSyncOps interface {
	DirFSync(root *os.Root) error
}

type atomicFileOps interface {
	chownOps
	dirSyncOps
}

type slotLookupOps interface {
	LookupSlot(name string) (slotAccount, error)
}

type sessionLockOps interface {
	flockOps
	fileIdentityOps
	chownOps
}

type storeLockOps interface {
	flockOps
	chownOps
}

type copyOps interface {
	chownOps
	CloneOrCopy(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error
}

type vmDirOps interface {
	chownOps
	EnsureDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int) error
}

type cgroupOps interface {
	EnsureSubCgroup(slotName, sessionID string) (path string, dev, ino uint64, err error)
	CheckCgroupVacancy(cgroupPath string, wantDev, wantIno uint64) (vacant bool, reason string)
	RemoveCgroup(cgroupPath string, wantDev, wantIno uint64) error
}

// runtimeOps composes host OS operations (flock, UID lookup, process killing,
// cgroup checks, jailed VMM launch, chown, reflink copy) so unit tests can
// exercise every path, race and refusal without root privileges.
type runtimeOps interface {
	flockOps
	fileIdentityOps
	slotLookupOps
	chownOps
	dirSyncOps
	cgroupOps
	BootID() string
	KillSlotProcesses(slotName string, uid, gid int, cgroupPath string, cgroupDev, cgroupIno uint64) error
	StartJailedVMM(params vmmLaunchParams, lease *slotLease) (pid int, err error)
	CloneOrCopy(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error
	EnsureDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int) error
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

// sparseCopy copies exactly wantSize bytes (bounded by maxBytes) from src to
// dst while preserving zero holes and checking ctx cancellation on each chunk.
// Bounding to the snapshotted size prevents concurrently growing files from
// consuming unbounded host storage or holding session locks indefinitely.
func sparseCopy(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error {
	if wantSize < 0 {
		return fmt.Errorf("invalid source disk size %d", wantSize)
	}
	if maxBytes > 0 && wantSize > maxBytes {
		return fmt.Errorf("source disk size %d exceeds maximum %d bytes", wantSize, maxBytes)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek source start: %w", err)
	}
	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek destination start: %w", err)
	}
	buf := make([]byte, 128<<10)
	var hole int64
	var copied int64
	lr := io.LimitReader(src, wantSize)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := lr.Read(buf)
		if n > 0 {
			if err := writeSparseChunk(dst, buf[:n], &hole); err != nil {
				return err
			}
			copied += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return fmt.Errorf("read source chunk: %w", rerr)
		}
	}
	if copied != wantSize {
		return fmt.Errorf("source disk truncated: copied %d of %d bytes: %w", copied, wantSize, io.ErrUnexpectedEOF)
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

func writeSparseChunk(dst *os.File, chunk []byte, hole *int64) error {
	if allZero(chunk) {
		*hole += int64(len(chunk))
		return nil
	}
	if *hole > 0 {
		if _, err := dst.Seek(*hole, io.SeekCurrent); err != nil {
			return fmt.Errorf("seek sparse hole: %w", err)
		}
		*hole = 0
	}
	if _, err := dst.Write(chunk); err != nil {
		return fmt.Errorf("write copy chunk: %w", err)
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
