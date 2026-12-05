package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/filelock"
)

var activeForwardSeq atomic.Uint64

// ActiveForward describes one live local port forward owned by a process on
// this laptop (from an attached session's auto-forwarder or `forward`).
type ActiveForward struct {
	Host       string `json:"host"`
	Session    string `json:"session"`
	RemotePort int    `json:"remote_port"`
	LocalPort  int    `json:"local_port"`
	PID        int    `json:"pid"`
}

// ForwardRemoteHost formats a remote listener address for ssh -L.
func ForwardRemoteHost(addr string) string {
	switch addr {
	case "::", "::1":
		return "[::1]"
	case "", "0.0.0.0", "127.0.0.1":
		return "127.0.0.1"
	}
	if strings.Contains(addr, ":") {
		return "[" + addr + "]"
	}
	return addr
}

// LocalPortFree reports whether 127.0.0.1:port can be bound right now.
func LocalPortFree(ctx context.Context, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// PickFreeLocalPort asks the kernel for an unused TCP port on 127.0.0.1.
func PickFreeLocalPort(ctx context.Context) int {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return 0
	}
	return addr.Port
}

// FormatPortForwardNotice returns the OSC 777 notification body for a newly
// forwarded port. When busy is true (or pair.Local != pair.Remote), it names
// the free local port chosen instead of the busy remote port number.
func FormatPortForwardNotice(pair ForwardPair, busy bool) string {
	if !busy && pair.Local == pair.Remote {
		return fmt.Sprintf("%d → http://127.0.0.1:%d", pair.Remote, pair.Local)
	}
	return fmt.Sprintf("%d → http://127.0.0.1:%d (port %d was busy)", pair.Remote, pair.Local, pair.Remote)
}

func (s *Store) activeForwardsDir() string {
	return filepath.Join(s.orDefault().StateDir(), "forwards")
}

func activeForwardsDir() string {
	return DefaultStore().activeForwardsDir()
}

// RegisterActiveForward records that this laptop process is forwarding
// host/session's remotePort on 127.0.0.1:localPort, holding an exclusive lock
// on a sibling .lock file under StateDir()/forwards/ while the .json payload is
// written atomically and left unlocked for cross-platform reads (Unix flock and
// Windows LockFileEx). If the process exits unexpectedly, the OS releases the
// lock so LookupActiveForward cleans up the stale files instead of returning a
// dead port.
func RegisterActiveForward(host, session string, remotePort, localPort int) func() {
	return DefaultStore().RegisterActiveForward(host, session, remotePort, localPort)
}

// RegisterActiveForward records an active local forward under s.StateDir()/forwards/.
func (s *Store) RegisterActiveForward(host, session string, remotePort, localPort int) func() {
	if host == "" || session == "" || remotePort < 1 || remotePort > 65535 || localPort < 1 || localPort > 65535 {
		return func() {}
	}
	dir := s.activeForwardsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	seq := activeForwardSeq.Add(1)
	pid := os.Getpid()
	base := filepath.Join(dir, fmt.Sprintf("%d-%d", pid, seq))
	lockPath := base + ".lock"
	tmpPath := base + ".tmp"
	jsonPath := base + ".json"

	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	ok, err := filelock.TryLockFile(lf, true)
	if err != nil || !ok {
		_ = lf.Close()
		_ = os.Remove(lockPath)
		return func() {}
	}
	b, err := json.Marshal(ActiveForward{
		Host:       host,
		Session:    session,
		RemotePort: remotePort,
		LocalPort:  localPort,
		PID:        pid,
	})
	if err != nil || os.WriteFile(tmpPath, append(b, '\n'), 0o600) != nil {
		_ = os.Remove(tmpPath)
		_ = filelock.UnlockFile(lf)
		_ = lf.Close()
		_ = os.Remove(lockPath)
		return func() {}
	}
	if err := os.Rename(tmpPath, jsonPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = filelock.UnlockFile(lf)
		_ = lf.Close()
		_ = os.Remove(lockPath)
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = os.Remove(jsonPath)
			_ = filelock.UnlockFile(lf)
			_ = lf.Close()
			_ = os.Remove(lockPath)
		})
	}
}

// LookupActiveForward returns the active local forward for host/session and
// remotePort if any live process on this laptop owns one. Unlocked stale files
// left by crashed processes are removed as they are encountered.
func LookupActiveForward(host, session string, remotePort int) (ActiveForward, bool) {
	return DefaultStore().LookupActiveForward(host, session, remotePort)
}

// LookupActiveForward returns the active local forward for host/session and
// remotePort under s.StateDir()/forwards/.
func (s *Store) LookupActiveForward(host, session string, remotePort int) (ActiveForward, bool) {
	if host == "" || session == "" || remotePort < 1 || remotePort > 65535 {
		return ActiveForward{}, false
	}
	dir := s.activeForwardsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ActiveForward{}, false
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if rec, ok := readLiveForwardMarker(filepath.Join(dir, entry.Name()), host, session, remotePort); ok {
			return rec, true
		}
	}
	return ActiveForward{}, false
}

func readLiveForwardMarker(jsonPath, host, session string, remotePort int) (ActiveForward, bool) {
	lockPath := strings.TrimSuffix(jsonPath, ".json") + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.Remove(jsonPath)
		}
		return ActiveForward{}, false
	}
	locked, lerr := filelock.TryLockFile(lf, true)
	if lerr == nil && locked {
		// No live process holds the lock; close before removing so Windows
		// cleans up both files without sharing violations.
		_ = filelock.UnlockFile(lf)
		_ = lf.Close()
		_ = os.Remove(jsonPath)
		_ = os.Remove(lockPath)
		return ActiveForward{}, false
	}
	_ = lf.Close()

	data, readErr := readBoundedRegularFile(jsonPath, 4096)
	if readErr != nil {
		return ActiveForward{}, false
	}
	var rec ActiveForward
	if json.Unmarshal(data, &rec) != nil {
		return ActiveForward{}, false
	}
	if rec.Host != host || rec.Session != session || rec.RemotePort != remotePort {
		return ActiveForward{}, false
	}
	if rec.LocalPort < 1 || rec.LocalPort > 65535 {
		return ActiveForward{}, false
	}
	return rec, true
}
