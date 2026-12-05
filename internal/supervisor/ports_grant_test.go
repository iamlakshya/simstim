package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func setupPortGrantSupervisor(t *testing.T) *Supervisor {
	t.Helper()
	tmp := testhome.TempDir(t, "pg-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))
	if err := os.MkdirAll(filepath.Join(tmp, "rn"), 0o700); err != nil {
		t.Fatal(err)
	}

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "port-test",
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	lf, err := host.OpenRotatingLog(paths.SupervisorLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lf.Close() })
	s := &Supervisor{
		id:         id,
		m:          m,
		log:        host.NewSessionLogger(lf),
		portGrants: map[int]*portGrant{},
	}
	t.Cleanup(func() { s.closeAllPorts() })
	return s
}

func readSingleProtoResp(t *testing.T, buf *bytes.Buffer) proto.Response {
	t.Helper()
	f, err := proto.Read(bufio.NewReader(buf))
	if err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	return resp
}

func TestPortGrantSerializesWithPolicyDeny(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	// Hold policyMu as an in-flight policy denial mutation does.
	s.policyMu.Lock()

	var grantBuf bytes.Buffer
	grantDone := make(chan struct{})
	go func() {
		defer close(grantDone)
		args, _ := json.Marshal(map[string]int{"port": 8080})
		s.handlePortGrant(proto.NewWriter(&grantBuf), proto.Request{ID: 1, Op: "port.grant", Args: args})
	}()

	// handlePortGrant must block on policyMu until the policy mutation finishes.
	select {
	case <-grantDone:
		t.Fatalf("handlePortGrant returned while policyMu was held")
	case <-time.After(60 * time.Millisecond):
	}

	// Commit a deny rule for port 8080 under policyMu and release policyMu.
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	if _, _, err := host.ApplySessionRuleToManifest(&cp, api.PolicyAddArgs{Action: "deny", Door: "port", Target: "8080"}); err != nil {
		t.Fatal(err)
	}
	if err := s.commitManifestPolicy(&cp); err != nil {
		t.Fatalf("commitManifestPolicy: %v", err)
	}
	s.policyMu.Unlock()

	select {
	case <-grantDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("handlePortGrant did not finish after policyMu unlock")
	}
	resp := readSingleProtoResp(t, &grantBuf)
	if resp.OK || resp.Error == nil || resp.Error.Code != "policy_denied" {
		t.Fatalf("handlePortGrant = %+v, want policy_denied error", resp)
	}
	s.portMu.Lock()
	_, granted := s.portGrants[8080]
	s.portMu.Unlock()
	if granted {
		t.Fatalf("denied port 8080 remained in portGrants")
	}
}

func TestPortGrantUpgradesPolicyGrantToRPCOwnership(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	// 1. Grant port 8081 from policy.
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	rule, _, err := host.ApplySessionRuleToManifest(&cp, api.PolicyAddArgs{Action: "allow", Door: "port", Target: "8081"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitManifestPolicy(&cp); err != nil {
		t.Fatalf("commitManifestPolicy: %v", err)
	}

	// 2. Explicitly grant the same port via RPC.
	res, perr := s.grantPort(8081)
	if perr != nil || res == nil || !res.AlreadyGranted {
		t.Fatalf("grantPort(8081) = (%+v, %+v), want AlreadyGranted", res, perr)
	}

	// 3. Remove the policy allow rule and reconcile: the explicit RPC grant must survive.
	s.mu.Lock()
	cp2 := snapshotManifest(s.m)
	s.mu.Unlock()
	if _, _, err := host.RemoveSessionRuleFromManifest(&cp2, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.commitManifestPolicy(&cp2); err != nil {
		t.Fatalf("commitManifestPolicy(cp2): %v", err)
	}

	s.portMu.Lock()
	g := s.portGrants[8081]
	s.portMu.Unlock()
	if g == nil || !g.fromRPC || g.fromPolicy {
		t.Fatalf("port 8081 grant = %+v, want active grant with fromRPC=true, fromPolicy=false", g)
	}
}

func TestPortRevokeClosesQuietGuestRelayStream(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	s.link = supLink

	guestPortStCh := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			guestPortStCh <- st
		}
	}()

	res, perr := s.grantPort(9090)
	if perr != nil {
		t.Fatalf("grantPort: %+v", perr)
	}
	hostClient, err := net.Dial("unix", res.Socket)
	if err != nil {
		t.Fatalf("dial port socket: %v", err)
	}
	defer hostClient.Close()

	guestSt := <-guestPortStCh
	defer guestSt.Close()

	// Guest stays completely quiet; revoking the grant must tear down the guest
	// stream and release the relay goroutine promptly.
	if !s.revokePort(9090) {
		t.Fatalf("revokePort(9090) = false, want true")
	}

	wgDone := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("relay goroutine remained blocked after port revocation on quiet guest")
	}
	peerCtx, peerCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer peerCancel()
	if !guestSt.WaitPeerGone(peerCtx) {
		t.Fatalf("expected guest port stream to observe full close (PeerGone=true)")
	}
}

func TestPortGrantConcurrentLeasesKeepSocketOpenUntilLastRevokes(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	res1, perr := s.grantPortLease(8082, "fwd-1")
	if perr != nil || res1 == nil || res1.AlreadyGranted || res1.Lease != "fwd-1" {
		t.Fatalf("grantPortLease(fwd-1) = (%+v, %+v)", res1, perr)
	}
	// Repeat grant with same lease is idempotent.
	res1Dup, perr := s.grantPortLease(8082, "fwd-1")
	if perr != nil || res1Dup == nil || !res1Dup.AlreadyGranted || res1Dup.Lease != "fwd-1" {
		t.Fatalf("grantPortLease(fwd-1 dup) = (%+v, %+v)", res1Dup, perr)
	}
	// Second concurrent forward acquires a second lease on the same port.
	res2, perr := s.grantPortLease(8082, "fwd-2")
	if perr != nil || res2 == nil || !res2.AlreadyGranted || res2.Lease != "fwd-2" || res2.Socket != res1.Socket {
		t.Fatalf("grantPortLease(fwd-2) = (%+v, %+v)", res2, perr)
	}

	// Revoking fwd-1 must NOT tear down the socket while fwd-2 holds a lease.
	if revoked := s.revokePortLease(8082, "fwd-1"); revoked {
		t.Fatalf("revokePortLease(fwd-1) = true while fwd-2 is still active")
	}
	if _, err := os.Stat(res1.Socket); err != nil {
		t.Fatalf("socket missing while fwd-2 still holds lease: %v", err)
	}

	// Revoking fwd-2 releases the last lease and tears down the socket.
	if revoked := s.revokePortLease(8082, "fwd-2"); !revoked {
		t.Fatalf("revokePortLease(fwd-2) = false, want true")
	}
	if _, err := os.Stat(res1.Socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after last lease revoked: %v", err)
	}
}

type stallWriteConn struct {
	net.Conn
	stall   chan struct{}
	unblock chan struct{}
}

func (c *stallWriteConn) Write(p []byte) (int, error) {
	select {
	case <-c.stall:
		<-c.unblock
	default:
	}
	return c.Conn.Write(p)
}

func TestPortGrantCloseAllBoundsWedgedStreams(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	rawSup, guestConn := net.Pipe()
	stalled := &stallWriteConn{Conn: rawSup, stall: make(chan struct{}), unblock: make(chan struct{})}
	supLink := link.New(stalled, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		close(stalled.unblock)
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	s.link = supLink

	if _, perr := s.grantPort(9095); perr != nil {
		t.Fatalf("grantPort: %+v", perr)
	}
	s.portMu.Lock()
	g := s.portGrants[9095]
	s.portMu.Unlock()

	const numStreams = 4
	accepted := make(chan *link.Stream, numStreams)
	go func() {
		for range numStreams {
			st, err := guestLink.Accept(context.Background())
			if err != nil {
				return
			}
			accepted <- st
		}
	}()
	for range numStreams {
		octx, ocancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := supLink.Open(octx, link.KindPort, map[string]int{"port": 9095})
		ocancel()
		if err != nil {
			t.Fatalf("supLink.Open: %v", err)
		}
		if !g.trackStream(st) {
			t.Fatal("trackStream returned false")
		}
		<-accepted
	}
	// Wedge the link transport so CloseRefused cannot flush close frames; without
	// a shared bounded deadline, 4 streams would linger sequentially for 4*5s=20s.
	close(stalled.stall)

	start := time.Now()
	g.closeAll()
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("closeAll on %d wedged streams took %s, want <= 1.5s", numStreams, elapsed)
	}
}

func TestPortRevokeAndRegrantSerializedAndMarksDirtyOnSaveFailure(t *testing.T) {
	s := setupPortGrantSupervisor(t)

	rawSup, guestConn := net.Pipe()
	stalled := &stallWriteConn{Conn: rawSup, stall: make(chan struct{}), unblock: make(chan struct{})}
	supLink := link.New(stalled, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		close(stalled.unblock)
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	s.link = supLink

	res, perr := s.grantPort(9096)
	if perr != nil || res == nil {
		t.Fatalf("grantPort(9096): (%+v, %+v)", res, perr)
	}
	s.portMu.Lock()
	g := s.portGrants[9096]
	s.portMu.Unlock()

	accepted := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			accepted <- st
		}
	}()
	octx, ocancel := context.WithTimeout(context.Background(), 2*time.Second)
	st, err := supLink.Open(octx, link.KindPort, map[string]int{"port": 9096})
	ocancel()
	if err != nil {
		t.Fatalf("supLink.Open: %v", err)
	}
	if !g.trackStream(st) {
		t.Fatal("trackStream returned false")
	}
	<-accepted
	close(stalled.stall)

	// Start revoking 9096 (closeAll will spend ~200ms draining the wedged stream),
	// then immediately race a fresh grant for the exact same port.
	revokeDone := make(chan bool, 1)
	go func() { revokeDone <- s.revokePort(9096) }()
	time.Sleep(20 * time.Millisecond)

	res2, perr2 := s.grantPort(9096)
	if perr2 != nil || res2 == nil {
		t.Fatalf("regrantPort(9096): (%+v, %+v)", res2, perr2)
	}
	if !<-revokeDone {
		t.Fatal("expected initial revokePort(9096) to return true")
	}
	if _, err := os.Stat(res2.Socket); err != nil {
		t.Fatalf("replacement port socket was removed by delayed revoke: %v", err)
	}
	s.mu.Lock()
	granted := append([]int(nil), s.m.GrantedPorts...)
	s.mu.Unlock()
	if len(granted) != 1 || granted[0] != 9096 {
		t.Fatalf("m.GrantedPorts = %v, want [9096]", granted)
	}

	// Simulate transient manifest save failure: persistGrantedPorts must mark dirty.
	mPath := paths.Manifest(s.id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mPath, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.dirty = false
	s.mu.Unlock()
	if !s.revokePort(9096) {
		t.Fatal("second revokePort(9096) = false, want true")
	}
	s.mu.Lock()
	dirty := s.dirty
	s.mu.Unlock()
	if !dirty {
		t.Fatal("expected s.dirty=true after port revocation manifest save failure")
	}
}
