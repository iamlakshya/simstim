package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Where a process runs, from its cgroup file: for the peer check of the
// session sockets (holder_peer.go), and for the helper's own entry points
// that act on a session (CheckCaller).

// peer is the process at the other end of a connection.
type peer struct {
	pid int
	uid int
	// alive reports whether the process that connected still lives, so
	// that no other process has its pid. It is nil when the kernel gives
	// no pidfd.
	alive func() bool
	// sameFD compares the connecting peer's pidfd against initFD when the
	// kernel supplied SO_PEERPIDFD. It is nil without SO_PEERPIDFD.
	sameFD func(initFD int) bool
	// done closes the pidfd, when there is one.
	done func()
}

// initPin pins the kernel identity of a host-namespace guest init process via
// a retained pidfd so a live replacement process that recycles wall-init's PID
// after exit can never impersonate it.
type initPin struct {
	mu      sync.RWMutex
	pid     int
	fd      int // >= 0 when backed by a real Linux pidfd; -1 in unit tests
	closed  bool
	aliveFn func() bool
	closeFn func()
}

func (p *initPin) alive() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return !p.closed && p.aliveFn != nil && p.aliveFn()
}

func (p *initPin) matchesPeer(cp peer) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed || p.aliveFn == nil || !p.aliveFn() {
		return false
	}
	if p.fd >= 0 && cp.sameFD != nil && !cp.sameFD(p.fd) {
		return false
	}
	return true
}

func (p *initPin) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	fn := p.closeFn
	p.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// readPeer is peerOf. Tests replace it.
var readPeer = peerOf

// openInitPin is openInitPidfd. Tests replace it.
var openInitPin = openInitPidfd

// peerPlace is where a peer process runs.
type peerPlace uint8

const (
	// placeOutside is outside every unit and scope of the sessions' slice.
	placeOutside peerPlace = iota
	// placeOwn is in this session's own unit, or below it.
	placeOwn
	// placeInside is in another unit or scope of the sessions' slice, or
	// in a place that the holder cannot read or trust. All count as inside.
	placeInside
)

// cgroupPaths reads a /proc/<pid>/cgroup file. Each line is
// "id:controllers:path", with id 0 for cgroup v2. It returns each record's
// path, split into its folders, and whether any record has a path below the
// root.
func cgroupPaths(cgroup []byte) (paths [][]string, belowRoot bool) {
	for _, line := range strings.Split(string(cgroup), "\n") {
		_, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		_, path, ok := strings.Cut(rest, ":")
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		belowRoot = belowRoot || path != "/"
		paths = append(paths, strings.Split(path, "/"))
	}
	return paths, belowRoot
}

// placeAmong says where a process with the cgroup paths runs, for the
// session whose unit is unit. A path with the sessions' slice in it is
// inside. The process is in the session's own unit only when, in every such
// path, the folder right after the first slice is unit. A program in
// session B may make a child group named after A's unit inside B's unit,
// and that stays B.
func placeAmong(paths [][]string, unit string) peerPlace {
	inside, own := false, true
	for _, dirs := range paths {
		i := slices.Index(dirs, brand.Slice)
		if i < 0 {
			continue
		}
		inside = true
		own = own && i+1 < len(dirs) && dirs[i+1] == unit
	}
	switch {
	case !inside:
		return placeOutside
	case own:
		return placeOwn
	}
	return placeInside
}

// placeIn says where a peer runs, from its /proc/<pid>/cgroup file, for the
// session whose unit is unit. cgroup v1 shows "/" for a process that is
// exiting, whatever its group was, and an unused v2 hierarchy shows "0::/"
// for every process. So a file with no path below the root says nothing,
// and the peer counts as inside, as with an empty or unreadable file. A live
// process on a host with a systemd user manager, the only host where the
// peer check is on, always has such a path.
func placeIn(cgroup []byte, unit string) peerPlace {
	paths, belowRoot := cgroupPaths(cgroup)
	if !belowRoot {
		return placeInside
	}
	return placeAmong(paths, unit)
}

// SelfCgroup reads this process's own cgroup file. Tests replace it, through
// hosttest.InSession, to run as a program inside a session.
var SelfCgroup = func() ([]byte, error) {
	return os.ReadFile(filepath.Join(procRoot, "self", "cgroup"))
}

// selfCgroupRequired is true where a process always has a cgroup file to
// read: on Linux. Tests set it to check the other case.
var selfCgroupRequired = runtime.GOOS == "linux"

// systemdPrivateSocket returns the path of the user's systemd private socket.
// It maps os.Getuid() through /proc/self/uid_map so a process in a child user
// namespace (such as `unshare --user --map-root-user --cgroup`) still finds
// the host user's systemd manager instead of looking for /run/user/0.
// Tests replace it.
var systemdPrivateSocket = func() string {
	return fmt.Sprintf("/run/user/%d/systemd/private", hostUID())
}

func hostUID() int {
	uid := os.Getuid()
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "uid_map"))
	if err != nil {
		return uid
	}
	return mapUID(uid, b)
}

func mapUID(uid int, uidMap []byte) int {
	for _, line := range strings.Split(string(uidMap), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		inStart, err1 := strconv.Atoi(f[0])
		outStart, err2 := strconv.Atoi(f[1])
		length, err3 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || err3 != nil || length <= 0 {
			continue
		}
		if uid >= inStart && uid-inStart < length {
			return outStart + (uid - inStart)
		}
	}
	return uid
}

// CgroupNamespaces returns the cgroup namespace of this process, and that of
// the user's systemd user manager, or "" when the user has no manager. The
// manager is the peer of its private socket, at its fixed place under
// /run/user, whatever this process's environment says. Tests replace it.
var CgroupNamespaces = func() (self, manager string, err error) {
	self, err = os.Readlink(filepath.Join(procRoot, "self", "ns", "cgroup"))
	if err != nil {
		return "", "", fmt.Errorf("read this process's cgroup namespace: %w", err)
	}
	sock := systemdPrivateSocket()
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "unix", sock)
	if errors.Is(err, os.ErrNotExist) {
		return self, "", nil
	}
	if err != nil {
		return self, "", fmt.Errorf("reach the user manager: %w", err)
	}
	defer conn.Close()
	p, err := readPeer(conn)
	if err != nil {
		return self, "", fmt.Errorf("read the user manager's process: %w", err)
	}
	if p.done != nil {
		defer p.done()
	}
	manager, err = os.Readlink(filepath.Join(procRoot, strconv.Itoa(p.pid), "ns", "cgroup"))
	if err != nil {
		if errors.Is(err, os.ErrPermission) && managerCgroupInSameNS(p.pid, p.alive) {
			return self, self, nil
		}
		return self, "", fmt.Errorf("read the user manager's cgroup namespace: %w", err)
	}
	if p.alive != nil && !p.alive() {
		return self, "", errors.New("the user manager exited while reading its cgroup namespace")
	}
	return self, manager, nil
}

// managerCgroupInSameNS reports whether the user manager at pid is visible at a
// real cgroup path outside the sessions' slice in this process's cgroup
// namespace. On hosts where the user manager has non-empty effective
// capabilities (such as CAP_WAKE_ALARM on Debian 13 with systemd 257),
// /proc/<pid>/ns/cgroup refuses readlink with EACCES while /proc/<pid>/cgroup
// stays world-readable. A process in a child cgroup namespace sees "/" or a
// "/.." ancestor path there, never a real path outside the sessions' slice.
func managerCgroupInSameNS(pid int, alive func() bool) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	if alive != nil && !alive() {
		return false
	}
	paths, belowRoot := cgroupPaths(b)
	if len(paths) == 0 || !belowRoot || placeAmong(paths, "") != placeOutside {
		return false
	}
	for _, dirs := range paths {
		if slices.Contains(dirs, "..") {
			return false
		}
	}
	return true
}

// The helper's refusals to act on a session, each with the code forbidden.
var (
	errCallerInside = &proto.Error{Code: "forbidden",
		Message: "the helper cannot act on a session from inside a session",
		Hint:    "Run it from outside every session, such as from the client on your laptop."}
	errCallerNamespace = &proto.Error{Code: "forbidden",
		Message: "the helper runs in a cgroup namespace other than the user manager's, so it cannot tell whether it runs inside a session",
		Hint:    "Run it from a login shell outside every session, or from the client on your laptop."}
)

// CheckCaller refuses to act on a session when this process runs inside a
// session: in a session's unit or a git scope, under the sessions' slice.
// Every entry point of the helper that deletes, resumes, restores, sends to,
// kills or renames a session calls it first, the bridge too.
//
// On Linux, a cgroup file that cannot be read or parsed counts as inside,
// as a peer's does. A cgroup namespace can show a process in a session's
// unit at "/": so where the user has a systemd user manager, and sessions
// run in units, this process must share the manager's cgroup namespace, and
// a file of roots only refuses too. Without a manager, there are no units.
// Off Linux, there are no units either, and it passes.
func CheckCaller() error {
	b, err := SelfCgroup()
	if err != nil {
		if selfCgroupRequired {
			return errCallerInside
		}
		return nil
	}
	paths, belowRoot := cgroupPaths(b)
	if len(paths) == 0 || placeAmong(paths, "") != placeOutside {
		return errCallerInside
	}
	if !selfCgroupRequired {
		return nil
	}
	self, manager, err := CgroupNamespaces()
	switch {
	case err != nil:
		return errCallerNamespace
	case manager == "":
		return nil
	case self != manager:
		return errCallerNamespace
	case !belowRoot:
		return errCallerInside
	}
	return nil
}

// inOwnUnit reports whether this process runs in the unit that launchHolder
// started for session id, under the sessions' slice. It reads cgroup v1 and
// v2 alike. Without a systemd user manager, a holder has no such unit.
func inOwnUnit(id string) bool {
	b, err := SelfCgroup()
	if err != nil {
		return false
	}
	paths, _ := cgroupPaths(b)
	return len(paths) > 0 && placeAmong(paths, UnitName(id)) == placeOwn
}

// peerPlaceOf says where the peer of conn runs for session id. It reads the
// peer's pid and uid, then its cgroup. A peer of another user, root included,
// counts as inside. Where the kernel gives a pidfd, it then checks that the
// same process still lives, so a pid that another process took in between
// cannot pass.
func peerPlaceOf(id string, conn net.Conn) peerPlace {
	p, err := readPeer(conn)
	if err != nil {
		return placeInside
	}
	if p.done != nil {
		defer p.done()
	}
	if p.pid <= 0 || p.uid != os.Getuid() {
		return placeInside
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(p.pid), "cgroup"))
	if err != nil {
		return placeInside
	}
	place := placeIn(b, UnitName(id))
	if p.alive != nil && !p.alive() {
		return placeInside
	}
	return place
}

func (h *Holder) peerUnitID() string {
	if h.guest != nil && h.guest.unitSessionID != "" {
		return h.guest.unitSessionID
	}
	return h.id
}

func (h *Holder) placeOf(conn net.Conn) peerPlace {
	return peerPlaceOf(h.peerUnitID(), conn)
}

// verifyHostGuestPlacement checks a host-namespace guest holder's own cgroup
// placement against UnitName(id). It never fails open on unreadable or empty
// cgroup files, wrong session units under the sessions' slice, unexpected
// placement when requireUnit is true, or hidden cgroup namespaces while a
// systemd user manager runs. Supported setups that legitimately have no
// systemd unit (non-systemd Linux hosts such as Docker containers, or
// non-Linux systems) return (false, nil), and on Linux the holder still
// enforces init PID, UID and liveness checks on holder.sock.
func verifyHostGuestPlacement(id string, requireUnit bool) (bool, error) {
	b, err := SelfCgroup()
	if err != nil {
		if selfCgroupRequired || requireUnit {
			return false, fmt.Errorf("cannot verify session unit placement (read cgroup: %w). Try: check /proc access on the host and start a new session", err)
		}
		return false, nil
	}
	paths, belowRoot := cgroupPaths(b)
	if len(paths) == 0 {
		if selfCgroupRequired || requireUnit {
			return false, errors.New("cannot verify session unit placement (empty or unparseable cgroup file). Try: check /proc access on the host and start a new session")
		}
		return false, nil
	}
	switch placeAmong(paths, UnitName(id)) {
	case placeOwn:
		return true, nil
	case placeInside:
		return false, fmt.Errorf("holder is in the wrong systemd unit for session %s. Try: restart the session from outside any session", id)
	case placeOutside:
		// Checked below against requireUnit and cgroup namespace isolation.
	}
	if requireUnit {
		return false, fmt.Errorf("holder is not running in expected systemd unit %s. Try: run `%s host doctor` to check the host's systemd user manager and restart the session", UnitName(id), brand.Name)
	}
	if selfCgroupRequired && !belowRoot {
		selfNS, managerNS, nsErr := CgroupNamespaces()
		if nsErr != nil || (managerNS != "" && selfNS != managerNS) {
			return false, fmt.Errorf("holder cannot verify unit %s from another cgroup namespace. Try: restart the session from outside any session", UnitName(id))
		}
	}
	return false, nil
}

// peerIsInit reports whether conn comes from the pinned host-namespace guest
// init process pin running under the same user, and (when checkUnit is true)
// in session id's own systemd unit.
//
// Because pin holds a pidfd opened for the original wall-init before
// holder.sock existed, confirming pin.matchesPeer(p) after reading SO_PEERCRED
// proves the original wall-init held pin.pid continuously across connect() and
// has not exited. Once wall-init exits, pin stays permanently dead, refusing
// any live replacement process that recycles pin.pid.
func peerIsInit(id string, conn net.Conn, pin *initPin, checkUnit bool) bool {
	if pin == nil || pin.pid <= 0 || !pin.alive() {
		return false
	}
	p, err := readPeer(conn)
	if err != nil {
		return false
	}
	if p.done != nil {
		defer p.done()
	}
	if p.pid != pin.pid || p.uid != os.Getuid() {
		return false
	}
	if checkUnit {
		b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(p.pid), "cgroup"))
		if err != nil {
			return false
		}
		if placeIn(b, UnitName(id)) != placeOwn {
			return false
		}
	}
	if p.alive != nil && !p.alive() {
		return false
	}
	return pin.matchesPeer(p)
}

// pidfdAnswer says what the answer of getsockopt(SO_PEERPIDFD) means. A
// kernel before Linux 6.5 does not know the option, and answers ENOPROTOOPT:
// the check works there without a pidfd. Any other error, such as EINVAL for
// a peer that has gone, ENODATA or EMFILE, refuses the peer.
func pidfdAnswer(err error) (pidfd, refuse bool) {
	switch {
	case err == nil:
		return true, false
	case errors.Is(err, syscall.ENOPROTOOPT):
		return false, false
	}
	return false, true
}

// pidfdAlive says what the answer of pidfd_send_signal(pidfd, 0) means.
// Only ESRCH says that the process has gone. EPERM, for one, says that it
// lives.
func pidfdAlive(err error) bool { return !errors.Is(err, syscall.ESRCH) }
