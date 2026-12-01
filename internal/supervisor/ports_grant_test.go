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
	if !guestSt.PeerGone() {
		t.Fatalf("expected guest port stream to observe full close (PeerGone=true)")
	}
}
