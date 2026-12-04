package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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

	data, readErr := os.ReadFile(jsonPath)
	if readErr != nil || len(data) > 4096 {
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

// ForwardOriginURL builds the separate-origin browser URL
// http://<id>.localhost:<localPort> for a forwarded session port.
func ForwardOriginURL(sessionID string, localPort int) (string, error) {
	id := strings.ToLower(strings.TrimSpace(sessionID))
	if !validDNSLabel(id) {
		return "", &UserError{
			Msg:  fmt.Sprintf("cannot build a localhost origin URL for session ID %q", CleanLine(sessionID)),
			Hint: fmt.Sprintf("Open http://127.0.0.1:%d in your browser instead.", localPort),
			Code: "bad_session_id",
			Kind: KindUsage,
		}
	}
	if localPort < 1 || localPort > 65535 {
		return "", &UserError{
			Msg:  fmt.Sprintf("local port %d is out of range", localPort),
			Hint: "Use a port between 1 and 65535.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	return fmt.Sprintf("http://%s.localhost:%d", id, localPort), nil
}

func validDNSLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validateForwardedBrowserURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return &UserError{
			Msg:  fmt.Sprintf("refusing to open unexpected URL %q", CleanLine(rawURL)),
			Hint: "Pass a listening port number to ports --open.",
			Code: "bad_url",
			Kind: KindUsage,
		}
	}
	host := strings.ToLower(u.Hostname())
	label, ok := strings.CutSuffix(host, ".localhost")
	portNum, perr := strconv.Atoi(u.Port())
	if !ok || !validDNSLabel(label) || perr != nil || portNum < 1 || portNum > 65535 {
		return &UserError{
			Msg:  fmt.Sprintf("refusing to open non-localhost URL %q", CleanLine(rawURL)),
			Hint: "Pass a listening port number to ports --open.",
			Code: "bad_url",
			Kind: KindUsage,
		}
	}
	return nil
}

func browserOpenCommand(goos, rawURL string, look func(string) (string, error)) (bin string, args []string, err error) {
	if err := validateForwardedBrowserURL(rawURL); err != nil {
		return "", nil, err
	}
	if look == nil {
		look = exec.LookPath
	}
	switch goos {
	case "darwin":
		path, lerr := look("open")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("open", rawURL)
		}
		return path, []string{rawURL}, nil
	case "windows":
		path, lerr := look("rundll32")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("rundll32", rawURL)
		}
		return path, []string{"url.dll,FileProtocolHandler", rawURL}, nil
	default:
		path, lerr := look("xdg-open")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("xdg-open", rawURL)
		}
		return path, []string{rawURL}, nil
	}
}

func noBrowserOpenerError(name, rawURL string) error {
	return &UserError{
		Msg:  fmt.Sprintf("could not find %s on PATH to open the browser", name),
		Hint: "Open " + rawURL + " in your browser.",
		Code: "no_browser",
	}
}

// OpenBrowser opens a validated http://<id>.localhost:<port> URL in this
// laptop's default browser without blocking on the browser process.
func OpenBrowser(ctx context.Context, rawURL string) error {
	bin, args, err := browserOpenCommand(runtime.GOOS, rawURL, exec.LookPath)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Nil stdout/stderr map to os.DevNull so GUI browsers spawned by xdg-open
	// never hold a pipe open and hang cmd.Run.
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("could not open %s in your browser: %v", rawURL, err),
			Hint: "Open " + rawURL + " in your browser.",
			Code: "browser_failed",
		}
	}
	return nil
}
