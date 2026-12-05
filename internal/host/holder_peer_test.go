package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/version"
)

// userMgr is the cgroup of a user's systemd user manager, as ops.go builds
// it, for uid 1000.
var userMgr = fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service/", 1000, 1000)

// The cgroup files of a fake peer, for the session id.
func outsideCgroup(string) string { return "0::/user.slice/user-1000.slice/session-3.scope\n" }

func otherCgroup(string) string {
	return "0::" + userMgr + brand.Slice + "/" + UnitName("othersess") + "\n"
}

func ownCgroup(id string) string { return "0::" + userMgr + brand.Slice + "/" + UnitName(id) + "\n" }

func gitScopeCgroup(string) string {
	return "0::" + userMgr + brand.Slice + "/" + brand.Name + "-git-0123abcd.scope\n"
}

func noCgroup(string) string { return "" }

// fakePid is the pid of every fake peer.
const fakePid = 4242

// fakePeerCgroup is the path of the fake peer's cgroup file, once fakePeer has
// made the fake /proc.
func fakePeerCgroup() string { return filepath.Join(procRoot, "4242", "cgroup") }

// fakePeer makes the peer of every connection the process fakePid, of this
// user. Its cgroup file holds cgroup, or is missing when cgroup is "". It
// lives while alive says so, and nil stands for a kernel without pidfds. It
// returns the count of pidfds closed.
func fakePeer(t *testing.T, cgroup string, alive func() bool) *atomic.Int32 {
	t.Helper()
	files := map[string]string{}
	if cgroup != "" {
		files["4242/cgroup"] = cgroup
	}
	fakeProc(t, files)
	closed := &atomic.Int32{}
	setReadPeer(t, func(net.Conn) (peer, error) {
		p := peer{pid: fakePid, uid: os.Getuid(), alive: alive}
		if alive != nil {
			p.done = func() { closed.Add(1) }
		}
		return p, nil
	})
	return closed
}

// setReadPeer replaces readPeer for the rest of the test. Call it before the
// holder serves, so that no connection reads it while it changes.
func setReadPeer(t *testing.T, read func(net.Conn) (peer, error)) {
	old := readPeer
	readPeer = read
	t.Cleanup(func() { readPeer = old })
}

// readyBytes are what the rig's agent prints, in raw mode, before it reads.
const readyBytes = "READY\x1b[?2004h\n"

// peerRig is a holder in this process, with both sockets open. Its agent
// prints readyBytes, then writes the first 6 bytes it reads to typed.
type peerRig struct {
	t      *testing.T
	h      *Holder
	typed  string
	closed *atomic.Int32 // the fake peer's pidfds closed
}

// rigPeer is the fake peer of a rig's connections.
type rigPeer struct {
	check  bool                         // the holder's peer check
	cgroup func(string) string          // the peer's cgroup file, for the session's ID
	alive  func() bool                  // nil: no pidfd
	read   func(net.Conn) (peer, error) // in place of the fake peer, when set
}

// peerHolder makes a holder for a new session in this process, with both
// sockets open, and the fake peer fp. Its agent does not run yet.
func peerHolder(t *testing.T, fp rigPeer, m *Manifest) (*Holder, *atomic.Int32) {
	t.Helper()
	secretHome(t)
	closed := fakePeer(t, fp.cgroup(m.ID), fp.alive)
	if fp.read != nil {
		setReadPeer(t, fp.read)
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	h := &Holder{id: m.ID, m: m, log: slog.New(slog.DiscardHandler), ring: ring.New(1 << 16),
		clients: map[*hclient]struct{}{}, readDone: make(chan struct{})}
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.closeSockets)
	h.peerCheck = fp.check
	return h, closed
}

func newPeerRig(t *testing.T, fp rigPeer) *peerRig {
	t.Helper()
	typed := filepath.Join(t.TempDir(), "typed")
	m := &Manifest{Schema: 1, ID: NewID(), Name: "peer",
		Agent: AgentInfo{Kind: "custom", Argv: []string{"/bin/sh", "-c", `stty raw -echo; printf 'READY\033[?2004h\n'; head -c 6 > "$0"; exec sleep 30`, typed}},
		Cwd:   t.TempDir(), Env: []string{"PATH=/usr/bin:/bin"}, Term: TermInfo{Cols: 80, Rows: 24}}
	h, closed := peerHolder(t, fp, m)
	if err := h.start(); err != nil {
		t.Fatal(err)
	}
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)
	go h.readLoop()
	// Kill the agent's group, close the terminal, reap the agent, and wait
	// for the reader, so that no test leaves a process behind. Check both.
	t.Cleanup(func() {
		pid := h.cmd.Process.Pid
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		h.ptmx.Close()
		_ = h.cmd.Wait()
		if h.cmd.ProcessState == nil {
			t.Error("the rig did not reap its agent")
		}
		if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("the rig's agent %d is still there: %v", pid, err)
		}
		select {
		case <-h.readDone:
		case <-time.After(5 * time.Second):
			t.Error("the rig's reader did not end")
		}
	})
	r := &peerRig{t: t, h: h, typed: typed, closed: closed}
	waitUntil(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.ring.End() >= int64(len(readyBytes))
	})
	return r
}

// rawConn is one connection to a holder's socket.
type rawConn struct {
	t *testing.T
	r *bufio.Reader
	w *proto.Writer
}

// dialHolder connects to sock, says hello as role, and returns the first
// frame that comes back.
func dialHolder(t *testing.T, sock, role string) (*rawConn, proto.Frame) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	rc := &rawConn{t: t, r: bufio.NewReader(c), w: proto.NewWriter(c)}
	if err := rc.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: role}); err != nil {
		t.Fatal(err)
	}
	return rc, rc.next()
}

func (r *peerRig) dial(sock, role string) (*rawConn, proto.Frame) {
	r.t.Helper()
	return dialHolder(r.t, sock, role)
}

// session connects to the session socket as the bridge does.
func (r *peerRig) session() *rawConn {
	r.t.Helper()
	rc, f := r.dial(paths.Socket(r.h.id), "bridge")
	if f.Type != proto.THello {
		r.t.Fatalf("the holder answered the hello with %v: %s", f.Type, f.Payload)
	}
	return rc
}

func (rc *rawConn) next() proto.Frame {
	rc.t.Helper()
	f, err := proto.Read(rc.r)
	if err != nil {
		rc.t.Fatalf("read a frame: %v", err)
	}
	return f
}

func (rc *rawConn) request(op string, args any) proto.Response {
	rc.t.Helper()
	req := proto.Request{ID: 7, Op: op}
	req.Args, _ = json.Marshal(args)
	if err := rc.w.WriteJSON(proto.TRequest, req); err != nil {
		rc.t.Fatal(err)
	}
	for {
		f := rc.next()
		if f.Type != proto.TResponse {
			continue
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil || resp.ID != 7 {
			rc.t.Fatalf("response %s (%v)", f.Payload, err)
		}
		return resp
	}
}

// ping sends a ping and checks the pong.
func (rc *rawConn) ping() {
	rc.t.Helper()
	if err := rc.w.Write(proto.TPing, []byte("p1")); err != nil {
		rc.t.Fatal(err)
	}
	if f := rc.next(); f.Type != proto.TPong || string(f.Payload) != "p1" {
		rc.t.Errorf("ping: %v %q", f.Type, f.Payload)
	}
}

// closedByHolder reports whether the holder closed the connection.
func (rc *rawConn) closedByHolder() bool {
	_, err := proto.Read(rc.r)
	return err != nil
}

// errorCode returns the code of an error frame, and checks its hint.
func errorCode(t *testing.T, f proto.Frame) string {
	t.Helper()
	var e proto.Error
	if f.Type != proto.TError || json.Unmarshal(f.Payload, &e) != nil {
		t.Fatalf("frame %v %s, want an error", f.Type, f.Payload)
	}
	if e.Message == "" || e.Hint == "" {
		t.Errorf("the error %+v needs a message and a hint", e)
	}
	return e.Code
}

// forbidden checks that a response is the error forbidden, with a hint.
func forbidden(t *testing.T, what string, resp proto.Response) {
	t.Helper()
	if resp.OK || resp.Error == nil || resp.Error.Code != "forbidden" || resp.Error.Hint == "" {
		t.Errorf("%s: got %+v, want forbidden with a hint", what, resp)
	}
}

// untouched checks that the session got no input, kept its name and runs.
func (r *peerRig) untouched() {
	r.t.Helper()
	time.Sleep(100 * time.Millisecond)
	if b, _ := os.ReadFile(r.typed); len(b) > 0 {
		r.t.Errorf("the agent read %q", b)
	}
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if r.h.exited || r.h.m.Name != "peer" || r.h.ring.End() != int64(len(readyBytes)) || len(r.h.clients) != 0 || r.h.hookSeen {
		r.t.Errorf("the session changed: exited %v, name %q, %d bytes, %d clients, hook seen %v",
			r.h.exited, r.h.m.Name, r.h.ring.End(), len(r.h.clients), r.h.hookSeen)
	}
}

// refusedRequests are every request that a peer without full access gets
// forbidden for. A kill that passed would end this test's process.
var refusedRequests = []struct {
	op   string
	args any
}{
	{"send", map[string]any{"text": "typed", "enter": true}},
	{"kill", nil},
	{"peek", map[string]int{"bytes": 100}},
	{"info", nil},
	{"rename", map[string]string{"name": "taken"}},
	{"ports", nil},
	{"hook", HookEvent{Event: "notification"}},
	{"secrets", secretsMsg{}},
	{"debug.start", nil},
}

// refusedFrames are the frames other than requests that such a peer gets
// forbidden for.
var refusedFrames = []struct {
	t proto.Type
	p string
}{
	{proto.TAttach, `{"cols":80,"rows":24,"last_offset":-1}`},
	{proto.TInput, "typed"},
	{proto.TResize, `{"cols":10,"rows":10}`},
}

// refusesEverything checks that a peer gets hello and ping, and forbidden
// for attach, input, send, kill, peek and every other request.
func (r *peerRig) refusesEverything() {
	r.t.Helper()
	r.session().ping()
	for _, rq := range refusedRequests {
		rc := r.session()
		forbidden(r.t, rq.op, rc.request(rq.op, rq.args))
		if !rc.closedByHolder() {
			r.t.Errorf("%s: the connection stays open after forbidden", rq.op)
		}
	}
	for _, f := range refusedFrames {
		rc := r.session()
		if err := rc.w.Write(f.t, []byte(f.p)); err != nil {
			r.t.Fatal(err)
		}
		if code := errorCode(r.t, rc.next()); code != "forbidden" {
			r.t.Errorf("frame %v: code %q", f.t, code)
		}
		if !rc.closedByHolder() {
			r.t.Errorf("frame %v: the connection stays open after forbidden", f.t)
		}
	}
	r.untouched()
}

func TestAProgramInAnotherSessionIsRefused(t *testing.T) {
	newPeerRig(t, rigPeer{check: true, cgroup: otherCgroup}).refusesEverything()
}

func TestAProgramInItsOwnSessionIsRefusedToo(t *testing.T) {
	newPeerRig(t, rigPeer{check: true, cgroup: ownCgroup}).refusesEverything()
}

func TestAGitScopeIsInside(t *testing.T) {
	newPeerRig(t, rigPeer{check: true, cgroup: gitScopeCgroup}).refusesEverything()
}

func TestAPeerWhoseCgroupCannotBeReadIsInside(t *testing.T) {
	newPeerRig(t, rigPeer{check: true, cgroup: noCgroup}).refusesEverything()
}

func TestAPeerThatCannotBeReadIsInside(t *testing.T) {
	t.Run("no credentials", func(t *testing.T) {
		newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup,
			read: func(net.Conn) (peer, error) { return peer{}, errors.New("no peer") }}).refusesEverything()
	})
	t.Run("no pid", func(t *testing.T) {
		// SO_PEERCRED gives pid 0 for a peer in a pid namespace that the
		// holder cannot see, and SO_PEERPIDFD can still give a pidfd: it
		// must be closed.
		var closed atomic.Int32
		newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup, read: func(net.Conn) (peer, error) {
			return peer{pid: 0, uid: os.Getuid(), alive: func() bool { return true }, done: func() { closed.Add(1) }}, nil
		}}).refusesEverything()
		if n := closed.Load(); n < int32(1+len(refusedRequests)+len(refusedFrames)) {
			t.Errorf("%d pidfds closed, want one for each connection", n)
		}
	})
	t.Run("another user", func(t *testing.T) {
		// Root, or another user, cannot pass, wherever its cgroup is.
		newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup, read: func(net.Conn) (peer, error) {
			return peer{pid: fakePid, uid: os.Getuid() + 1}, nil
		}}).refusesEverything()
	})
}

func TestAReusedPidCannotPass(t *testing.T) {
	// The process that connected is gone: the pid's cgroup file, which says
	// outside, may be another process's now.
	r := newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup, alive: func() bool { return false }})
	r.refusesEverything()
	if r.closed.Load() == 0 {
		t.Error("the pidfds stay open")
	}
}

// The zero value of access lets nothing through, not even a ping.
// It goes through the holder's own dispatcher, as a connection does.
func TestNoAccessRefusesEverything(t *testing.T) {
	r := newPeerRig(t, rigPeer{cgroup: outsideCgroup})
	for _, f := range []proto.Frame{
		{Type: proto.TPing, Payload: []byte("p")},
		{Type: proto.TInput, Payload: []byte("abcdef")},
		{Type: proto.TRequest, Payload: []byte(`{"id":1,"op":"send","args":{"text":"abcdef"}}`)},
	} {
		var in, out bytes.Buffer
		if err := proto.NewWriter(&in).Write(f.Type, f.Payload); err != nil {
			t.Fatal(err)
		}
		c := &hclient{w: proto.NewWriter(&out), done: make(chan struct{})}
		r.h.dispatch(c, bufio.NewReader(&in))
		if !bytes.Contains(out.Bytes(), []byte(`"forbidden"`)) {
			t.Errorf("frame %v without access got %q", f.Type, out.Bytes())
		}
	}
	r.untouched()
}

// TestAttachFromOutsideKeepsEveryByte attaches through the peer check, from
// a peer outside every session, and checks the bytes both ways: the agent's
// output reaches the client unchanged, and so does the client's input.
func TestAttachFromOutsideKeepsEveryByte(t *testing.T) {
	r := newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup, alive: func() bool { return true }})
	rc := r.session()
	if err := rc.w.WriteJSON(proto.TAttach, proto.Attach{Session: r.h.id, Cols: 80, Rows: 24, LastOffset: -1}); err != nil {
		t.Fatal(err)
	}
	if f := rc.next(); f.Type != proto.TAttached {
		t.Fatalf("attach: %v %s", f.Type, f.Payload)
	}
	var got []byte
	for len(got) < len(readyBytes) {
		f := rc.next()
		if f.Type != proto.TOutput {
			continue
		}
		off, data, err := proto.DecodeOutput(f.Payload)
		if err != nil || off != int64(len(got)) {
			t.Fatalf("output at %d: %v", off, err)
		}
		got = append(got, data...)
	}
	if string(got) != readyBytes {
		t.Fatalf("output = %q, want %q", got, readyBytes)
	}
	in := []byte("\x1b[A\x03\r\x00")
	if err := rc.w.Write(proto.TInput, in); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		b, _ := os.ReadFile(r.typed)
		return bytes.Equal(b, in)
	})
	if r.closed.Load() == 0 {
		t.Error("the pidfd stays open after the check")
	}
}

func TestAPeerOutsideMayDoEverything(t *testing.T) {
	r := newPeerRig(t, rigPeer{check: true, cgroup: outsideCgroup, alive: func() bool { return true }})
	for _, op := range []string{"info", "peek", "ports"} {
		if resp := r.session().request(op, nil); !resp.OK {
			t.Errorf("%s from outside: %+v", op, resp.Error)
		}
	}
	if resp := r.session().request("rename", map[string]string{"name": "renamed"}); !resp.OK {
		t.Errorf("rename from outside: %+v", resp.Error)
	}
	if resp := r.session().request("send", map[string]any{"text": "abcdef"}); !resp.OK {
		t.Errorf("send from outside: %+v", resp.Error)
	}
	waitUntil(t, func() bool {
		b, _ := os.ReadFile(r.typed)
		return string(b) == "abcdef"
	})
	if n := r.closed.Load(); n < 5 {
		t.Errorf("%d pidfds closed after 5 checks", n)
	}
}

// The session socket takes no hook events, from any peer (spec 10.4).
func TestTheSessionSocketTakesNoHookEvents(t *testing.T) {
	for _, check := range []bool{false, true} {
		r := newPeerRig(t, rigPeer{check: check, cgroup: outsideCgroup, alive: func() bool { return true }})
		forbidden(t, "hook on the session socket", r.session().request("hook", notification("on the session socket")))
		r.untouched()
	}
}

func TestWithoutThePeerCheckTheSessionSocketServesAll(t *testing.T) {
	// No systemd user manager: no unit, so no peer check. The holder never
	// asks for the peer, and serves a program whatever its cgroup says.
	r := newPeerRig(t, rigPeer{cgroup: otherCgroup, read: func(net.Conn) (peer, error) {
		t.Error("the holder read the peer without the peer check")
		return peer{}, errors.New("no peer")
	}})
	if resp := r.session().request("send", map[string]any{"text": "abcdef"}); !resp.OK {
		t.Fatalf("send: %+v", resp.Error)
	}
	waitUntil(t, func() bool {
		b, _ := os.ReadFile(r.typed)
		return string(b) == "abcdef"
	})
	// On the hook socket, the holder falls back to the role check without
	// asking for the peer.
	f, _ := r.hookEvent("bridge", notification("as the bridge"))
	if code := errorCode(t, f); code != "forbidden" {
		t.Errorf("role bridge without peer check: code %q", code)
	}
	if _, resp := r.hookEvent(roleHook, notification("from the hook")); resp == nil || !resp.OK {
		t.Errorf("role hook without peer check: %+v", resp)
	}
}

// hookEvent sends a hook event on the hook socket as role. It returns the
// frame that answered the hello, and the answer to the event when the hello
// passed.
func (r *peerRig) hookEvent(role string, ev HookEvent) (proto.Frame, *proto.Response) {
	r.t.Helper()
	rc, f := r.dial(paths.HookSocket(r.h.id), role)
	if f.Type != proto.THello {
		return f, nil
	}
	resp := rc.request("hook", ev)
	return f, &resp
}

// notified reports whether the holder took a notification with msg.
func (r *peerRig) notified(msg string) bool {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	return r.h.needInput && r.h.notifyMsg == msg && r.h.hookSeen
}

func notification(msg string) HookEvent {
	p, _ := json.Marshal(map[string]string{"message": msg})
	return HookEvent{Event: "notification", Payload: p}
}

func sessionStart(id string) HookEvent {
	p, _ := json.Marshal(map[string]string{"session_id": id, "source": "startup"})
	return HookEvent{Event: "session-start", Payload: p}
}

func TestTheHookSocketTakesOnlyHookEvents(t *testing.T) {
	r := newPeerRig(t, rigPeer{cgroup: outsideCgroup})
	// The role must be hook.
	f, _ := r.hookEvent("bridge", notification("as the bridge"))
	if code := errorCode(t, f); code != "forbidden" {
		t.Errorf("role bridge: code %q", code)
	}
	// The op must be hook.
	for _, op := range []string{"send", "kill", "peek", "info", "secrets"} {
		rc, f := r.dial(paths.HookSocket(r.h.id), roleHook)
		if f.Type != proto.THello {
			t.Fatalf("hello: %v %s", f.Type, f.Payload)
		}
		forbidden(t, op+" on the hook socket", rc.request(op, map[string]any{"text": "typed"}))
		if !rc.closedByHolder() {
			t.Errorf("%s: the hook socket stays open after forbidden", op)
		}
	}
	// No other frame either, not even a ping.
	for _, ft := range []proto.Type{proto.TPing, proto.TAttach, proto.TInput} {
		rc, _ := r.dial(paths.HookSocket(r.h.id), roleHook)
		if err := rc.w.Write(ft, []byte("{}")); err != nil {
			t.Fatal(err)
		}
		if code := errorCode(t, rc.next()); code != "forbidden" {
			t.Errorf("frame %v on the hook socket: code %q", ft, code)
		}
	}
	r.untouched()
	// A hook event updates the session.
	if _, resp := r.hookEvent(roleHook, notification("from the hook")); resp == nil || !resp.OK {
		t.Fatalf("hook: %+v", resp)
	}
	if !r.notified("from the hook") {
		t.Error("the hook did not reach the session")
	}
}

func TestAHookReachesOnlyItsOwnSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cgroup func(string) string
		alive  func() bool
		ok     bool
	}{
		{"its own session", ownCgroup, nil, true},
		{"below its own unit", func(id string) string { return "0::" + userMgr + brand.Slice + "/" + UnitName(id) + "/tool\n" }, nil, true},
		{"outside every session", outsideCgroup, nil, true},
		{"another session", otherCgroup, nil, false},
		{"another session, in a group named after this one", func(id string) string {
			return "0::" + userMgr + brand.Slice + "/" + UnitName("othersess") + "/" + UnitName(id) + "\n"
		}, nil, false},
		{"a git scope", gitScopeCgroup, nil, false},
		{"a cgroup that cannot be read", noCgroup, nil, false},
		{"a pid that another process took", ownCgroup, func() bool { return false }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newPeerRig(t, rigPeer{check: true, cgroup: tc.cgroup, alive: tc.alive})
			// The holder keeps an agent's session ID only in the agent's
			// form. So the session counts as Claude Code's here, and the
			// hook sends a UUID.
			const agentUUID = "3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f"
			r.h.mu.Lock()
			r.h.m.Agent.Kind = "claude"
			r.h.mu.Unlock()
			f, resp := r.hookEvent(roleHook, notification("hook"))
			_, resp2 := r.hookEvent(roleHook, sessionStart(agentUUID))
			switch {
			case tc.ok && (resp == nil || !resp.OK || resp2 == nil || !resp2.OK):
				t.Fatalf("the hook was refused: %v %s", f.Type, f.Payload)
			case !tc.ok && f.Type == proto.THello:
				t.Fatalf("the hook was let in: %+v", resp)
			case !tc.ok:
				if code := errorCode(t, f); code != "forbidden" {
					t.Fatalf("code %q", code)
				}
			}
			if got := r.notified("hook"); got != tc.ok {
				t.Errorf("the session took the hook: %v, want %v", got, tc.ok)
			}
			r.h.mu.Lock()
			agentID := r.h.m.Agent.AgentSessionID
			r.h.mu.Unlock()
			if (agentID == agentUUID) != tc.ok {
				t.Errorf("the agent's ID is %q", agentID)
			}
		})
	}
}

// secretsRig is a holder that waits for its secrets, with the fake peer in
// another session's unit.
func secretsRig(t *testing.T) (*Holder, chan []string) {
	t.Helper()
	m := &Manifest{Schema: 1, ID: NewID(), Name: "s", Agent: AgentInfo{Kind: "custom", Argv: []string{"/bin/true"}},
		Cwd: t.TempDir(), Env: []string{"PATH=/usr/bin:/bin"}, Term: TermInfo{Cols: 80, Rows: 24}, Secrets: []string{"OPENAI_API_KEY"}}
	h, _ := peerHolder(t, rigPeer{check: true, cgroup: otherCgroup}, m)
	done := make(chan []string, 1)
	go func() { done <- h.awaitSecrets([]string{"OPENAI_API_KEY"}, 5*time.Second) }()
	return h, done
}

// While the holder waits for its secrets, a program inside a session gets
// what it gets later: a pong for a ping, and forbidden for the rest, the
// secrets too. The client's values still arrive after it.
func TestWhileItWaitsForSecretsAProgramInsideIsRefused(t *testing.T) {
	h, done := secretsRig(t)
	sock := paths.Socket(h.id)
	rc, f := dialHolder(t, sock, "bridge")
	if f.Type != proto.THello {
		t.Fatalf("hello: %v %s", f.Type, f.Payload)
	}
	rc.ping()
	if err := rc.w.Write(proto.TAttach, []byte(`{"cols":80,"rows":24,"last_offset":-1}`)); err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, rc.next()); code != "forbidden" {
		t.Errorf("attach while it waits: code %q", code)
	}
	rc, _ = dialHolder(t, sock, "bridge")
	forbidden(t, "secrets from inside a session", rc.request("secrets", secretsMsg{Env: map[string]api.Secret{"OPENAI_API_KEY": "planted"}}))

	// The client, outside every session, still delivers the values.
	if err := os.WriteFile(fakePeerCgroup(), []byte(outsideCgroup("")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := deliverSecrets(h.id, map[string]api.Secret{"OPENAI_API_KEY": secretValue}); err != nil {
		t.Fatal(err)
	}
	if env := <-done; len(env) != 1 || env[0] != "OPENAI_API_KEY="+secretValue {
		t.Fatalf("the holder took %q", env)
	}
}

func TestSecretsFromInsideAreRefused(t *testing.T) {
	h, done := secretsRig(t)
	_, err := HolderRequest(h.id, "secrets", secretsMsg{Env: map[string]api.Secret{"OPENAI_API_KEY": secretValue}}, time.Second)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "forbidden" {
		t.Fatalf("secrets from inside a session: %v", err)
	}
	// A new session that cannot pass its secrets from inside a session says
	// why, with the holder's own error: a retry cannot help.
	err = secretsFailed(deliverSecrets(h.id, map[string]api.Secret{"OPENAI_API_KEY": secretValue}))
	if !errors.As(err, &pe) || pe.Code != "forbidden" || pe.Message != errInside.Message || pe.Hint != errInside.Hint {
		t.Fatalf("new from inside a session: %v", err)
	}
	if err := secretsFailed(errors.New("timed out")); !errors.As(err, &pe) || pe.Code != "secrets_failed" {
		t.Fatalf("new when the secrets did not arrive: %v", err)
	}
	if err := os.WriteFile(fakePeerCgroup(), []byte(outsideCgroup("")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := deliverSecrets(h.id, map[string]api.Secret{"OPENAI_API_KEY": secretValue}); err != nil {
		t.Fatal(err)
	}
	if env := <-done; len(env) != 1 {
		t.Fatalf("the holder took %d secrets", len(env))
	}
}

// A new session with secrets, started from inside a session, fails with the
// holder's own refusal, not with "try again": a retry cannot help. Its
// holder runs in this process, and waits for its secrets.
func TestANewSessionFromInsideSaysWhyItsSecretsFailed(t *testing.T) {
	secretHome(t)
	fakePeer(t, otherCgroup(""), nil)
	oldWait, oldStart := stopWait, startHolder
	stopWait = 100 * time.Millisecond
	t.Cleanup(func() { stopWait, startHolder = oldWait, oldStart })
	startHolder = func(m *Manifest) error {
		h := &Holder{id: m.ID, m: m, log: slog.New(slog.DiscardHandler), ring: ring.New(1 << 16), clients: map[*hclient]struct{}{}}
		if err := h.listen(); err != nil {
			return err
		}
		t.Cleanup(h.closeSockets)
		h.peerCheck = true
		go h.awaitSecrets(m.Secrets, 3*time.Second)
		return nil
	}
	id := NewID()
	m := &Manifest{Schema: 1, ID: id, Name: "s", Agent: AgentInfo{Kind: "custom", Argv: []string{"/bin/true"}},
		Cwd: t.TempDir(), Secrets: []string{"OPENAI_API_KEY"}}
	_, err := startSession(m, map[string]api.Secret{"OPENAI_API_KEY": secretValue})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "forbidden" || pe.Message != errInside.Message || pe.Hint != errInside.Hint {
		t.Fatalf("new from inside a session: %v", err)
	}
	if _, err := os.Stat(paths.SessionDir(id)); !os.IsNotExist(err) {
		t.Errorf("the failed session was not removed: %v", err)
	}
}

func TestLoadHolderManifestHostPeerCheck(t *testing.T) {
	secretHome(t)
	gdir := paths.GuestRuntimeDir("chld2222")
	t.Setenv(brand.Env("GUEST_SOCKET"), filepath.Join(gdir, "holder.sock"))
	t.Setenv(brand.Env("GUEST_HOOK_SOCKET"), filepath.Join(gdir, "hook.sock"))
	t.Setenv(brand.Env("GUEST_EVENTS_FD"), "")

	raw, err := json.Marshal(GuestStartConfig{
		Manifest:      Manifest{Schema: 1, ID: "chld2222", Name: "child"},
		HostPeerCheck: true,
		RequireUnit:   true,
		UnitSessionID: "prim1111",
		InitPID:       7777,
	})
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = r.Close()
	})

	g, m, err := loadHolderManifest("chld2222")
	if err != nil {
		t.Fatalf("loadHolderManifest: %v", err)
	}
	if m.ID != "chld2222" {
		t.Fatalf("manifest ID = %q, want chld2222", m.ID)
	}
	if !g.hostPeerCheck || !g.requireUnit || g.unitSessionID != "prim1111" || g.initPID != 7777 {
		t.Fatalf("guestConfig = (hostPeerCheck=%v, requireUnit=%v, unitSessionID=%q, initPID=%d), want (true, true, prim1111, 7777)",
			g.hostPeerCheck, g.requireUnit, g.unitSessionID, g.initPID)
	}
}

func TestGuestHostPeerCheckListen(t *testing.T) {
	oldReq := selfCgroupRequired
	selfCgroupRequired = true
	t.Cleanup(func() { selfCgroupRequired = oldReq })

	for _, tc := range []struct {
		name          string
		id            string
		unitSessionID string
		hostPeerCheck bool
		requireUnit   bool
		missingSelf   bool
		selfCgroup    string
		cgNS          func() (string, string, error)
		initPID       int
		initPin       *initPin
		openPin       func(int) (*initPin, error)
		wantErr       bool
		wantPeerCheck bool
	}{
		{
			name:          "host-namespace primary in own unit enables peer check",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   true,
			selfCgroup:    ownCgroup("prim1111"),
			initPID:       1111,
			wantPeerCheck: true,
		},
		{
			name:          "host-namespace child in primary unit enables peer check",
			id:            "chld2222",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   true,
			selfCgroup:    ownCgroup("prim1111"),
			initPID:       1111,
			wantPeerCheck: true,
		},
		{
			name:          "host-namespace child in wrong unit refuses startup",
			id:            "chld2222",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    ownCgroup("chld2222"),
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace in foreign session unit refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    otherCgroup(""),
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace moved outside expected unit refuses startup",
			id:            "chld2222",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   true,
			selfCgroup:    outsideCgroup(""),
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace missing self cgroup refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			missingSelf:   true,
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace empty self cgroup refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    "",
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace root cgroup in child cgroup namespace refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    "0::/\n",
			cgNS:          func() (string, string, error) { return "cgroup:[2]", "cgroup:[1]", nil },
			initPID:       1111,
			wantErr:       true,
		},
		{
			name:          "host-namespace missing pidfd support refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    "0::/\n",
			cgNS:          func() (string, string, error) { return "cgroup:[2]", "", nil },
			initPID:       1111,
			openPin: func(int) (*initPin, error) {
				return nil, fmt.Errorf("open pidfd: %w. Try: run on Linux 5.3 or later with pidfd support", syscall.ENOSYS)
			},
			wantErr: true,
		},
		{
			name:          "host-namespace exited init pidfd refuses startup",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   true,
			selfCgroup:    ownCgroup("prim1111"),
			initPID:       1111,
			initPin:       &initPin{pid: 1111, fd: -1, aliveFn: func() bool { return false }},
			wantErr:       true,
		},
		{
			name:          "host-namespace docker container without systemd starts without unit check",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    "0::/\n",
			cgNS:          func() (string, string, error) { return "cgroup:[2]", "", nil },
			initPID:       1111,
			wantPeerCheck: false,
		},
		{
			name:          "host-namespace detached outside systemd slice starts without unit check",
			id:            "prim1111",
			unitSessionID: "prim1111",
			hostPeerCheck: true,
			requireUnit:   false,
			selfCgroup:    outsideCgroup(""),
			initPID:       1111,
			wantPeerCheck: false,
		},
		{
			name:          "isolated walled guest holder keeps peer check off",
			id:            "wall3333",
			unitSessionID: "",
			hostPeerCheck: false,
			selfCgroup:    ownCgroup("wall3333"),
			initPID:       1111,
			wantPeerCheck: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secretHome(t)
			files := map[string]string{}
			if !tc.missingSelf {
				files["self/cgroup"] = tc.selfCgroup
			}
			fakeProc(t, files)
			if tc.cgNS != nil {
				oldNS := CgroupNamespaces
				CgroupNamespaces = tc.cgNS
				t.Cleanup(func() { CgroupNamespaces = oldNS })
			}
			oldOpenPin := openInitPin
			if tc.openPin != nil {
				openInitPin = tc.openPin
			} else {
				openInitPin = func(pid int) (*initPin, error) {
					if pid <= 0 {
						return nil, errors.New("guest init PID is missing. Try: restart the session")
					}
					return &initPin{pid: pid, fd: -1, aliveFn: func() bool { return true }}, nil
				}
			}
			t.Cleanup(func() { openInitPin = oldOpenPin })
			gdir := paths.GuestRuntimeDir(tc.id)
			sock := filepath.Join(gdir, "holder.sock")
			hookSock := filepath.Join(gdir, "hook.sock")
			h := &Holder{
				id:      tc.id,
				m:       &Manifest{Schema: 1, ID: tc.id, Name: "guest-peer"},
				log:     slog.New(slog.DiscardHandler),
				ring:    ring.New(1 << 16),
				clients: map[*hclient]struct{}{},
				guest: &guestConfig{
					socket:        sock,
					hookSocket:    hookSock,
					hostPeerCheck: tc.hostPeerCheck,
					requireUnit:   tc.requireUnit,
					unitSessionID: tc.unitSessionID,
					initPID:       tc.initPID,
					initPin:       tc.initPin,
				},
			}
			err := h.listen()
			if tc.wantErr {
				if err == nil {
					t.Cleanup(h.closeSockets)
					t.Fatalf("listen() succeeded (peerCheck=%v), want error", h.peerCheck)
				}
				if !strings.Contains(err.Error(), "Try:") {
					t.Fatalf("listen() error %q missing Try: hint", err.Error())
				}
				if _, statErr := os.Stat(sock); !os.IsNotExist(statErr) {
					t.Errorf("failed listen() created holder socket %s", sock)
				}
				return
			}
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(h.closeSockets)
			if h.peerCheck != tc.wantPeerCheck {
				t.Fatalf("peerCheck = %v, want %v", h.peerCheck, tc.wantPeerCheck)
			}
		})
	}
}

func TestGuestHostPeerCheckSockets(t *testing.T) {
	oldReq := selfCgroupRequired
	selfCgroupRequired = true
	t.Cleanup(func() { selfCgroupRequired = oldReq })

	const (
		initPID    = 5100
		agentPID   = 5200
		foreignPID = 5300
		outsidePID = 5400
	)
	for _, sessionCase := range []struct {
		name   string
		id     string
		unitID string
	}{
		{"primary session", "prim1111", "prim1111"},
		{"child session in primary unit", "chld2222", "prim1111"},
	} {
		t.Run(sessionCase.name, func(t *testing.T) {
			secretHome(t)
			gdir := paths.GuestRuntimeDir(sessionCase.id)
			sock := filepath.Join(gdir, "holder.sock")
			hookSock := filepath.Join(gdir, "hook.sock")

			procFiles := map[string]string{
				"self/cgroup":                        ownCgroup(sessionCase.unitID),
				strconv.Itoa(initPID) + "/cgroup":    ownCgroup(sessionCase.unitID),
				strconv.Itoa(agentPID) + "/cgroup":   ownCgroup(sessionCase.unitID),
				strconv.Itoa(foreignPID) + "/cgroup": otherCgroup(""),
				strconv.Itoa(outsidePID) + "/cgroup": outsideCgroup(""),
			}
			fakeProc(t, procFiles)

			var curPeer atomic.Pointer[peer]
			setReadPeer(t, func(net.Conn) (peer, error) {
				p := curPeer.Load()
				if p == nil {
					return peer{}, errors.New("no fake peer")
				}
				return *p, nil
			})
			setPeer := func(pid, uid int, alive func() bool, sameFD func(int) bool) *atomic.Int32 {
				closed := &atomic.Int32{}
				p := peer{pid: pid, uid: uid, alive: alive, sameFD: sameFD}
				if alive != nil {
					p.done = func() { closed.Add(1) }
				}
				curPeer.Store(&p)
				return closed
			}

			var initAlive atomic.Bool
			initAlive.Store(true)
			var pinClosed atomic.Int32
			pin := &initPin{
				pid:     initPID,
				fd:      99,
				aliveFn: initAlive.Load,
				closeFn: func() { pinClosed.Add(1) },
			}

			h := &Holder{
				id:      sessionCase.id,
				m:       &Manifest{Schema: 1, ID: sessionCase.id, Name: "guest-peer", Agent: AgentInfo{Kind: "custom"}},
				log:     slog.New(slog.DiscardHandler),
				ring:    ring.New(1 << 16),
				clients: map[*hclient]struct{}{},
				guest: &guestConfig{
					socket:        sock,
					hookSocket:    hookSock,
					hostPeerCheck: true,
					requireUnit:   true,
					unitSessionID: sessionCase.unitID,
					initPID:       initPID,
					initPin:       pin,
				},
			}
			if err := h.listen(); err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() {
				h.closeSockets()
				if pinClosed.Load() != 1 {
					t.Errorf("initPin close count = %d, want 1", pinClosed.Load())
				}
			})
			if !h.peerCheck {
				t.Fatal("listen() did not enable peerCheck for host-namespace guest holder")
			}
			go h.acceptLoop(h.ln, false)
			go h.acceptLoop(h.hookLn, true)

			// 1. Foreign session peer is refused on hook.sock and holder.sock.
			setPeer(foreignPID, os.Getuid(), func() bool { return true }, func(int) bool { return false })
			_, f := dialHolder(t, hookSock, roleHook)
			if code := errorCode(t, f); code != "forbidden" {
				t.Fatalf("foreign hook code = %q, want forbidden", code)
			}
			h.mu.Lock()
			if h.needInput || h.notifyMsg != "" {
				h.mu.Unlock()
				t.Fatalf("foreign hook modified holder state: needInput=%v notifyMsg=%q", h.needInput, h.notifyMsg)
			}
			h.mu.Unlock()

			rc, f := dialHolder(t, sock, "bridge")
			if f.Type != proto.THello {
				t.Fatalf("foreign holder hello: %v %s", f.Type, f.Payload)
			}
			rc.ping()
			forbidden(t, "foreign send on holder.sock", rc.request(api.OpSend, map[string]any{"text": "hi"}))
			if !rc.closedByHolder() {
				t.Error("foreign connection to holder.sock stayed open after refusal")
			}

			// 2. Session's own agent (same unit, pid != initPID) is allowed on
			// hook.sock but refused on holder.sock.
			setPeer(agentPID, os.Getuid(), func() bool { return true }, func(int) bool { return false })
			rc, f = dialHolder(t, hookSock, roleHook)
			if f.Type != proto.THello {
				t.Fatalf("own agent hook hello: %v %s", f.Type, f.Payload)
			}
			resp := rc.request("hook", notification("own-agent-hook"))
			if !resp.OK {
				t.Fatalf("own agent hook refused: %+v", resp)
			}
			h.mu.Lock()
			gotNeed, gotMsg := h.needInput, h.notifyMsg
			h.mu.Unlock()
			if !gotNeed || gotMsg != "own-agent-hook" {
				t.Fatalf("own agent hook state = (%v, %q), want (true, own-agent-hook)", gotNeed, gotMsg)
			}

			rc, f = dialHolder(t, sock, "bridge")
			if f.Type != proto.THello {
				t.Fatalf("own agent holder hello: %v %s", f.Type, f.Payload)
			}
			if err := rc.w.Write(proto.TAttach, []byte(`{"cols":80,"rows":24,"last_offset":-1}`)); err != nil {
				t.Fatal(err)
			}
			if code := errorCode(t, rc.next()); code != "forbidden" {
				t.Fatalf("own agent attach on holder.sock code = %q, want forbidden", code)
			}
			if !rc.closedByHolder() {
				t.Error("own agent connection to holder.sock stayed open after attach refusal")
			}

			// 3. Process outside every session (pid != initPID) is also refused on
			// holder.sock so outside callers must go through the supervisor socket.
			setPeer(outsidePID, os.Getuid(), func() bool { return true }, func(int) bool { return false })
			rc, f = dialHolder(t, sock, "bridge")
			if f.Type != proto.THello {
				t.Fatalf("outside holder hello: %v %s", f.Type, f.Payload)
			}
			forbidden(t, "outside status on holder.sock", rc.request("sockets", nil))

			// 4. Expected wall-init peer (pinned initPID, matching pidfd, same UID,
			// own unit, live pidfd) gets full access on holder.sock and closes its pidfd.
			closed := setPeer(initPID, os.Getuid(), func() bool { return true }, func(fd int) bool { return fd == 99 })
			rc, f = dialHolder(t, sock, "bridge")
			if f.Type != proto.THello {
				t.Fatalf("wall-init holder hello: %v %s", f.Type, f.Payload)
			}
			resp = rc.request("sockets", nil)
			if !resp.OK {
				t.Fatalf("wall-init sockets request failed: %+v", resp)
			}
			var st socketsState
			if err := json.Unmarshal(resp.Result, &st); err != nil || !st.PeerCheck {
				t.Fatalf("wall-init sockets result = %s (%v), want peer_check=true", resp.Result, err)
			}
			if closed.Load() == 0 {
				t.Error("wall-init pidfd was not closed")
			}

			// 5. Spoofed / stale / recycled initPID cases on holder.sock are refused.
			for _, bad := range []struct {
				name      string
				pid       int
				uid       int
				alive     func() bool
				sameFD    func(int) bool
				initLives bool
				cgroup    string
			}{
				{"dead connector pidfd", initPID, os.Getuid(), func() bool { return false }, func(int) bool { return true }, true, ownCgroup(sessionCase.unitID)},
				{"mismatched pidfd identity", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, true, ownCgroup(sessionCase.unitID)},
				{"live replacement process on recycled initPID", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, false, ownCgroup(sessionCase.unitID)},
				{"wrong uid", initPID, os.Getuid() + 1, func() bool { return true }, func(int) bool { return true }, true, ownCgroup(sessionCase.unitID)},
				{"initPID in foreign unit", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return true }, true, otherCgroup("")},
				{"initPID outside sessions", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return true }, true, outsideCgroup("")},
				{"unreadable cgroup", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return true }, true, ""},
			} {
				t.Run(bad.name, func(t *testing.T) {
					initAlive.Store(bad.initLives)
					t.Cleanup(func() { initAlive.Store(true) })
					cgPath := filepath.Join(procRoot, strconv.Itoa(initPID), "cgroup")
					if bad.cgroup == "" {
						_ = os.Remove(cgPath)
					} else if err := os.WriteFile(cgPath, []byte(bad.cgroup), 0o600); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						_ = os.WriteFile(cgPath, []byte(ownCgroup(sessionCase.unitID)), 0o600)
					})
					badClosed := setPeer(bad.pid, bad.uid, bad.alive, bad.sameFD)
					rc, f := dialHolder(t, sock, "bridge")
					if f.Type != proto.THello {
						t.Fatalf("hello: %v %s", f.Type, f.Payload)
					}
					forbidden(t, bad.name, rc.request("sockets", nil))
					if bad.initLives && badClosed.Load() == 0 {
						t.Errorf("%s: pidfd was not closed", bad.name)
					}
				})
			}

			// 6. Missing initPID fails closed at listen().
			t.Run("zero initPID fails closed", func(t *testing.T) {
				oldOpenPin := openInitPin
				openInitPin = func(pid int) (*initPin, error) {
					if pid <= 0 {
						return nil, errors.New("guest init PID is missing. Try: restart the session")
					}
					return &initPin{pid: pid, fd: -1, aliveFn: func() bool { return true }}, nil
				}
				t.Cleanup(func() { openInitPin = oldOpenPin })
				zeroDir := filepath.Join(gdir, "zero")
				zeroSock := filepath.Join(zeroDir, "holder.sock")
				zeroHook := filepath.Join(zeroDir, "hook.sock")
				zh := &Holder{
					id:      sessionCase.id,
					m:       &Manifest{Schema: 1, ID: sessionCase.id, Name: "guest-peer-zero"},
					log:     slog.New(slog.DiscardHandler),
					ring:    ring.New(1 << 16),
					clients: map[*hclient]struct{}{},
					guest: &guestConfig{
						socket:        zeroSock,
						hookSocket:    zeroHook,
						hostPeerCheck: true,
						requireUnit:   true,
						unitSessionID: sessionCase.unitID,
						initPID:       0,
					},
				}
				err := zh.listen()
				if err == nil {
					t.Cleanup(zh.closeSockets)
					t.Fatal("listen() succeeded with zero initPID, want error")
				}
				if !strings.Contains(err.Error(), "Try:") {
					t.Fatalf("zero initPID error %q missing Try: hint", err.Error())
				}
			})
		})
	}

	// Non-systemd Linux setup (e.g. Docker container with no user manager):
	// unit peerCheck is off, yet holder.sock MUST still pin wall-init's kernel
	// identity via pidfd, refusing foreign peers, own agent, and a live
	// replacement process that recycles wall-init's PID after wall-init exits.
	t.Run("no systemd unit still enforces pinned init identity on holder.sock", func(t *testing.T) {
		secretHome(t)
		gdir := paths.GuestRuntimeDir("dock1111")
		sock := filepath.Join(gdir, "holder.sock")
		hookSock := filepath.Join(gdir, "hook.sock")
		fakeProc(t, map[string]string{"self/cgroup": "0::/\n"})
		oldNS := CgroupNamespaces
		CgroupNamespaces = func() (string, string, error) { return "cgroup:[2]", "", nil }
		t.Cleanup(func() { CgroupNamespaces = oldNS })

		var curPeer atomic.Pointer[peer]
		setReadPeer(t, func(net.Conn) (peer, error) {
			p := curPeer.Load()
			if p == nil {
				return peer{}, errors.New("no fake peer")
			}
			return *p, nil
		})
		setPeer := func(pid, uid int, alive func() bool, sameFD func(int) bool) *atomic.Int32 {
			closed := &atomic.Int32{}
			p := peer{pid: pid, uid: uid, alive: alive, sameFD: sameFD}
			if alive != nil {
				p.done = func() { closed.Add(1) }
			}
			curPeer.Store(&p)
			return closed
		}

		var initAlive atomic.Bool
		initAlive.Store(true)
		var pinClosed atomic.Int32
		pin := &initPin{
			pid:     initPID,
			fd:      88,
			aliveFn: initAlive.Load,
			closeFn: func() { pinClosed.Add(1) },
		}

		h := &Holder{
			id:      "dock1111",
			m:       &Manifest{Schema: 1, ID: "dock1111", Name: "docker-guest", Agent: AgentInfo{Kind: "custom"}},
			log:     slog.New(slog.DiscardHandler),
			ring:    ring.New(1 << 16),
			clients: map[*hclient]struct{}{},
			guest: &guestConfig{
				socket:        sock,
				hookSocket:    hookSock,
				hostPeerCheck: true,
				requireUnit:   false,
				unitSessionID: "dock1111",
				initPID:       initPID,
				initPin:       pin,
			},
		}
		if err := h.listen(); err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() {
			h.closeSockets()
			if pinClosed.Load() != 1 {
				t.Errorf("initPin close count = %d, want 1", pinClosed.Load())
			}
		})
		if h.peerCheck {
			t.Fatal("peerCheck = true without systemd manager, want false")
		}
		go h.acceptLoop(h.ln, false)

		// Expected original wall-init peer is allowed while alive.
		closed := setPeer(initPID, os.Getuid(), func() bool { return true }, func(fd int) bool { return fd == 88 })
		rc, f := dialHolder(t, sock, "bridge")
		if f.Type != proto.THello {
			t.Fatalf("wall-init hello: %v %s", f.Type, f.Payload)
		}
		resp := rc.request("sockets", nil)
		if !resp.OK {
			t.Fatalf("wall-init sockets failed: %+v", resp)
		}
		if closed.Load() == 0 {
			t.Error("wall-init pidfd was not closed")
		}

		for _, denied := range []struct {
			name      string
			pid       int
			uid       int
			alive     func() bool
			sameFD    func(int) bool
			initLives bool
		}{
			{"foreign session peer", foreignPID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, true},
			{"own agent peer", agentPID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, true},
			{"outside peer", outsidePID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, true},
			{"dead connector pidfd", initPID, os.Getuid(), func() bool { return false }, func(int) bool { return true }, true},
			{"mismatched pidfd identity", initPID, os.Getuid(), func() bool { return true }, func(int) bool { return false }, true},
			{"wrong uid", initPID, os.Getuid() + 1, func() bool { return true }, func(int) bool { return true }, true},
			// Original wall-init exits; a live attacker process recycles initPID
			// with a live SO_PEERPIDFD (even without sameFD inode differentiation,
			// e.g. Linux 5.3-6.8). The exited initPin MUST refuse it.
			{"live replacement process on recycled initPID", initPID, os.Getuid(), func() bool { return true }, nil, false},
		} {
			t.Run(denied.name, func(t *testing.T) {
				initAlive.Store(denied.initLives)
				t.Cleanup(func() { initAlive.Store(true) })
				badClosed := setPeer(denied.pid, denied.uid, denied.alive, denied.sameFD)
				rc, f := dialHolder(t, sock, "bridge")
				if f.Type != proto.THello {
					t.Fatalf("hello: %v %s", f.Type, f.Payload)
				}
				forbidden(t, denied.name, rc.request(api.OpSend, map[string]any{"text": "hi"}))
				if !rc.closedByHolder() {
					t.Errorf("%s: connection stayed open after refusal", denied.name)
				}
				if denied.initLives && badClosed.Load() == 0 {
					t.Errorf("%s: pidfd was not closed", denied.name)
				}
			})
		}
	})
}
