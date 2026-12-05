package host

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

// bridgeConn runs the bridge in this process, over pipes, and says hello.
type bridgeConn struct {
	t *testing.T
	w *proto.Writer
	r *bufio.Reader
}

func newBridgeConn(t *testing.T) *bridgeConn {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	go func() {
		_ = RunBridge(inR, outW)
		_ = outW.Close()
		close(done)
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		<-done
	})
	b := &bridgeConn{t: t, w: proto.NewWriter(inW), r: bufio.NewReader(outR)}
	if err := b.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(b.r); err != nil || f.Type != proto.THello {
		t.Fatalf("hello: %v %v", f.Type, err)
	}
	return b
}

// next reads the next frame of type ft, with a deadline.
func (b *bridgeConn) next(ft proto.Type) proto.Frame {
	b.t.Helper()
	got := make(chan proto.Frame, 1)
	go func() {
		for {
			f, err := proto.Read(b.r)
			if err != nil {
				close(got)
				return
			}
			if f.Type == ft {
				got <- f
				return
			}
		}
	}()
	select {
	case f, ok := <-got:
		if !ok {
			b.t.Fatalf("the bridge ended before a frame %v", ft)
		}
		return f
	case <-time.After(10 * time.Second):
		b.t.Fatalf("no frame %v from the bridge", ft)
	}
	return proto.Frame{}
}

func (b *bridgeConn) request(op string, args any) proto.Response {
	b.t.Helper()
	req := proto.Request{ID: 9, Op: op}
	req.Args, _ = json.Marshal(args)
	if err := b.w.WriteJSON(proto.TRequest, req); err != nil {
		b.t.Fatal(err)
	}
	var resp proto.Response
	if err := json.Unmarshal(b.next(proto.TResponse).Payload, &resp); err != nil {
		b.t.Fatal(err)
	}
	return resp
}

// A program in a session can run the helper's bridge itself. That bridge
// refuses every request that acts on a session, and every attach: it would
// stop and remove sessions through systemd, past their sockets.
func TestTheBridgeInsideASessionRefusesToActOnASession(t *testing.T) {
	alertHome(t)
	fakeProc(t, map[string]string{"self/cgroup": ownCgroup("abcd2345")})
	b := newBridgeConn(t)
	for _, want := range []string{
		api.OpPorts, api.OpArm, api.OpHostPurge,
		api.OpDebugStart, api.OpDebugStop, api.OpDebugProfile,
		api.OpDebugSave, api.OpDebugCollect, api.OpDebugRead,
	} {
		if !sessionOps[want] {
			t.Errorf("sessionOps missing %q", want)
		}
	}
	for op := range sessionOps {
		forbidden(t, op+" from a bridge inside a session", b.request(op, map[string]string{"id": "abcd2345", "text": "x", "name": "x"}))
	}
	if err := b.w.WriteJSON(proto.TAttach, proto.Attach{Session: "abcd2345", Cols: 80, Rows: 24, LastOffset: -1}); err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, b.next(proto.TError)); code != "forbidden" {
		t.Errorf("attach from a bridge inside a session: %q", code)
	}
	// What acts on no session still works.
	if resp := b.request("ls", nil); !resp.OK {
		t.Errorf("ls from a bridge inside a session: %+v", resp.Error)
	}
}

func TestTheBridgeOutsideEverySessionActsOnSessions(t *testing.T) {
	alertHome(t)
	fakeProc(t, map[string]string{"self/cgroup": outsideCgroup("")})
	userManager(t, "cgroup:[1]", "cgroup:[1]", nil)
	b := newBridgeConn(t)
	if resp := b.request("delete", map[string]string{"id": "abcd2345"}); resp.OK || resp.Error == nil || resp.Error.Code != "not_found" {
		t.Errorf("delete of no session from outside: %+v", resp.Error)
	}
}

// On Linux, a helper that cannot read or parse its own cgroup file counts
// as inside a session, as a peer does. Off Linux, there are no sessions'
// units, and it acts.
func TestTheHelperFailsClosedWhenItCannotPlaceItself(t *testing.T) {
	alertHome(t)
	old := selfCgroupRequired
	t.Cleanup(func() { selfCgroupRequired = old })
	selfCgroupRequired = true
	for name, files := range map[string]map[string]string{
		"a missing file":       {},
		"an unreadable file":   {"self/cgroup/x": "a folder, not a file"},
		"a file with no lines": {"self/cgroup": "garbage\n"},
		"a session's unit":     {"self/cgroup": ownCgroup("abcd2345")},
		"a git scope":          {"self/cgroup": gitScopeCgroup("")},
	} {
		fakeProc(t, files)
		if err := CheckCaller(); !errors.Is(err, errCallerInside) {
			t.Errorf("%s: %v, want forbidden", name, err)
		}
		if _, err := Delete("abcd2345"); !errors.Is(err, errCallerInside) {
			t.Errorf("%s: delete gave %v, want forbidden", name, err)
		}
	}
	// The bridge refuses too, with a missing file.
	fakeProc(t, map[string]string{})
	forbidden(t, "delete from a bridge that cannot place itself", newBridgeConn(t).request("delete", map[string]string{"id": "abcd2345"}))
	// Without a user manager, as on a Docker host, there are no sessions'
	// units: this process lives, so roots only, even beside an unused v2
	// root, say that it is outside.
	userManager(t, "cgroup:[1]", "", nil)
	for _, self := range []string{"0::/\n", "1:name=systemd:/\n0::/\n", outsideCgroup("")} {
		fakeProc(t, map[string]string{"self/cgroup": self})
		if err := CheckCaller(); err != nil {
			t.Errorf("%q: %v", self, err)
		}
	}
	// Off Linux, a missing file means no sessions' units.
	selfCgroupRequired = false
	fakeProc(t, map[string]string{})
	if err := CheckCaller(); err != nil {
		t.Errorf("off Linux, with no cgroup file: %v", err)
	}
}

// A cgroup namespace shows a process in a session's unit at "/". So where
// the user has a systemd user manager, the helper must share its cgroup
// namespace, and a cgroup file of roots only refuses as well.
func TestTheHelperNeedsTheManagersCgroupNamespace(t *testing.T) {
	alertHome(t)
	old := selfCgroupRequired
	t.Cleanup(func() { selfCgroupRequired = old })
	selfCgroupRequired = true
	for _, tc := range []struct {
		name, self, ns, manager string
		err                     error
		want                    error
	}{
		{"a login shell", outsideCgroup(""), "cgroup:[1]", "cgroup:[1]", nil, nil},
		{"a namespace of its own, at its root", "0::/\n", "cgroup:[2]", "cgroup:[1]", nil, errCallerNamespace},
		{"a namespace of its own, below its root", "0::/tool\n", "cgroup:[2]", "cgroup:[1]", nil, errCallerNamespace},
		{"roots only, in the manager's namespace", "0::/\n", "cgroup:[1]", "cgroup:[1]", nil, errCallerInside},
		{"v1 roots beside a v2 root, in the manager's namespace", "1:name=systemd:/\n0::/\n", "cgroup:[1]", "cgroup:[1]", nil, errCallerInside},
		{"namespaces that cannot be read", outsideCgroup(""), "", "", errors.New("no /proc"), errCallerNamespace},
		{"no user manager, at the root", "0::/\n", "cgroup:[2]", "", nil, nil},
	} {
		fakeProc(t, map[string]string{"self/cgroup": tc.self})
		userManager(t, tc.ns, tc.manager, tc.err)
		if err := CheckCaller(); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if tc.want == nil {
			continue
		}
		if _, err := Delete("abcd2345"); !errors.Is(err, tc.want) {
			t.Errorf("%s: delete gave %v, want %v", tc.name, err, tc.want)
		}
	}
}

// When the user manager holds effective capabilities (such as on Debian 13
// with systemd 257), /proc/<mgr>/ns/cgroup returns EACCES, so
// managerCgroupInSameNS falls back to checking /proc/<mgr>/cgroup.
func TestManagerCgroupInSameNS(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pid    int
		cgroup string
		alive  func() bool
		want   bool
	}{
		{"same namespace manager", 42, "0::" + userMgr + "init.scope\n", func() bool { return true }, true},
		{"ancestor relative path", 42, "0::/../../init.scope\n", func() bool { return true }, false},
		{"root only", 42, "0::/\n", func() bool { return true }, false},
		{"inside sessions slice", 42, "0::" + userMgr + brand.Slice + "/s-a.service\n", func() bool { return true }, false},
		{"exited pidfd", 42, "0::" + userMgr + "init.scope\n", func() bool { return false }, false},
		{"invalid pid", 0, "0::" + userMgr + "init.scope\n", nil, false},
	} {
		files := map[string]string{}
		if tc.pid > 0 {
			files[strconv.Itoa(tc.pid)+"/cgroup"] = tc.cgroup
		}
		fakeProc(t, files)
		if got := managerCgroupInSameNS(tc.pid, tc.alive); got != tc.want {
			t.Errorf("%s: managerCgroupInSameNS = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestCgroupNamespacesEACCESFallback exercises the real CgroupNamespaces and
// CheckCaller code paths over a Unix socket when /proc/<mgr>/ns/cgroup fails
// with EACCES (as with a non-dumpable systemd --user on Debian 13).
func TestCgroupNamespacesEACCESFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0000 permission checks")
	}
	alertHome(t)
	oldReq := selfCgroupRequired
	selfCgroupRequired = true
	t.Cleanup(func() { selfCgroupRequired = oldReq })

	// Stand-in for /run/user/<uid>/systemd/private.
	sockDir := testhome.TempDir(t, "mgr")
	sockPath := filepath.Join(sockDir, "private")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	oldSock := systemdPrivateSocket
	systemdPrivateSocket = func() string { return sockPath }
	t.Cleanup(func() { systemdPrivateSocket = oldSock })

	const mgrPID = 4242
	aliveVal := true
	oldReadPeer := readPeer
	readPeer = func(net.Conn) (peer, error) {
		return peer{pid: mgrPID, uid: os.Getuid(), alive: func() bool { return aliveVal }}, nil
	}
	t.Cleanup(func() { readPeer = oldReadPeer })

	setupProc := func(t *testing.T, selfCG, mgrCG string, mgrCGReadable bool) {
		t.Helper()
		dir := t.TempDir()
		oldProc := procRoot
		procRoot = dir
		t.Cleanup(func() {
			// Restore permissions so TempDir cleanup can remove everything.
			_ = os.Chmod(filepath.Join(dir, strconv.Itoa(mgrPID), "ns"), 0o700)
			procRoot = oldProc
		})
		write := func(rel, body string) {
			p := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("self/cgroup", selfCG)
		selfNS := filepath.Join(dir, "self", "ns", "cgroup")
		if err := os.MkdirAll(filepath.Dir(selfNS), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("cgroup:[4026531835]", selfNS); err != nil {
			t.Fatal(err)
		}
		mgrNSDir := filepath.Join(dir, strconv.Itoa(mgrPID), "ns")
		if err := os.MkdirAll(mgrNSDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("cgroup:[4026531835]", filepath.Join(mgrNSDir, "cgroup")); err != nil {
			t.Fatal(err)
		}
		// Deny traverse/read on /proc/<mgr>/ns so os.Readlink returns EACCES.
		if err := os.Chmod(mgrNSDir, 0o000); err != nil {
			t.Fatal(err)
		}
		if mgrCGReadable {
			write(strconv.Itoa(mgrPID)+"/cgroup", mgrCG)
		}
	}

	t.Run("outside session passes on EACCES when manager cgroup is in same namespace", func(t *testing.T) {
		aliveVal = true
		setupProc(t, outsideCgroup(""), "0::"+userMgr+"init.scope\n", true)
		selfNS, mgrNS, err := CgroupNamespaces()
		if err != nil || selfNS != "cgroup:[4026531835]" || mgrNS != selfNS {
			t.Fatalf("CgroupNamespaces() = (%q, %q, %v), want same namespace with nil err", selfNS, mgrNS, err)
		}
		if err := CheckCaller(); err != nil {
			t.Fatalf("CheckCaller() = %v, want nil", err)
		}
		b := newBridgeConn(t)
		if resp := b.request("delete", map[string]string{"id": "abcd2345"}); resp.OK || resp.Error == nil || resp.Error.Code != "not_found" {
			t.Fatalf("bridge delete from outside on EACCES = %+v, want not_found (allowed)", resp.Error)
		}
	})

	t.Run("inside session is still refused on EACCES", func(t *testing.T) {
		aliveVal = true
		setupProc(t, ownCgroup("abcd2345"), "0::"+userMgr+"init.scope\n", true)
		if err := CheckCaller(); !errors.Is(err, errCallerInside) {
			t.Fatalf("CheckCaller() = %v, want errCallerInside", err)
		}
		b := newBridgeConn(t)
		forbidden(t, "delete from inside session on EACCES", b.request("delete", map[string]string{"id": "abcd2345"}))
	})

	t.Run("child cgroup namespace with ancestor .. is refused and bridge keeps namespace reason", func(t *testing.T) {
		aliveVal = true
		setupProc(t, "0::/\n", "0::/../../init.scope\n", true)
		if err := CheckCaller(); !errors.Is(err, errCallerNamespace) {
			t.Fatalf("CheckCaller() = %v, want errCallerNamespace", err)
		}
		b := newBridgeConn(t)
		resp := b.request("delete", map[string]string{"id": "abcd2345"})
		forbidden(t, "delete from child cgroup namespace", resp)
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "cgroup namespace") {
			t.Fatalf("bridge error = %+v, want cgroup namespace message", resp.Error)
		}
	})

	t.Run("exited manager pidfd fails closed on EACCES", func(t *testing.T) {
		aliveVal = false
		setupProc(t, outsideCgroup(""), "0::"+userMgr+"init.scope\n", true)
		if err := CheckCaller(); !errors.Is(err, errCallerNamespace) {
			t.Fatalf("CheckCaller() with exited manager = %v, want errCallerNamespace", err)
		}
	})

	t.Run("unreadable manager cgroup fails closed on EACCES", func(t *testing.T) {
		aliveVal = true
		setupProc(t, outsideCgroup(""), "", false)
		if err := CheckCaller(); !errors.Is(err, errCallerNamespace) {
			t.Fatalf("CheckCaller() without manager cgroup = %v, want errCallerNamespace", err)
		}
	})
}
