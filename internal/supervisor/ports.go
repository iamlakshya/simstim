package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const portStreamOpenTimeout = 5 * time.Second

// portGrant owns one active Unix socket listener exposing one guest TCP port
// on the host while its grant holds (spec 7.4). No TCP port opens on the host.
type portGrant struct {
	port       int
	socket     string
	ln         net.Listener
	done       chan struct{}
	fromRPC    bool
	rpcLeases  map[string]struct{}
	fromPolicy bool

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]struct{}
	streams map[*link.Stream]struct{}
}

func (g *portGrant) hasRPC() bool {
	return g.fromRPC || len(g.rpcLeases) > 0
}

func (g *portGrant) track(c net.Conn) bool {
	if !g.trackIfOpen(c) {
		_ = c.Close()
		return false
	}
	return true
}

func (g *portGrant) trackIfOpen(c net.Conn) bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.conns[c] = struct{}{}
	g.mu.Unlock()
	return true
}

func (g *portGrant) untrack(c net.Conn) {
	g.mu.Lock()
	delete(g.conns, c)
	g.mu.Unlock()
}

func (g *portGrant) trackStream(st *link.Stream) bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	if g.streams == nil {
		g.streams = map[*link.Stream]struct{}{}
	}
	g.streams[st] = struct{}{}
	g.mu.Unlock()
	return true
}

func (g *portGrant) untrackStream(st *link.Stream) {
	g.mu.Lock()
	delete(g.streams, st)
	g.mu.Unlock()
}

const portCloseRefusedBudget = 200 * time.Millisecond

func (g *portGrant) closeAll() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	conns := g.conns
	streams := g.streams
	g.conns = nil
	g.streams = nil
	g.mu.Unlock()

	_ = g.ln.Close()
	_ = os.Remove(g.socket)
	closePortStreams(streams)
	for c := range conns {
		_ = c.Close()
	}
}

func closePortStreams(streams map[*link.Stream]struct{}) {
	if len(streams) == 0 {
		return
	}
	dl := time.Now().Add(portCloseRefusedBudget)
	if len(streams) == 1 {
		for st := range streams {
			_ = st.SetWriteDeadline(dl)
			_ = st.CloseRefused()
		}
		return
	}
	var wg sync.WaitGroup
	for st := range streams {
		wg.Go(func() {
			_ = st.SetWriteDeadline(dl)
			_ = st.CloseRefused()
		})
	}
	wg.Wait()
}

func (s *Supervisor) handlePortGrant(w *proto.Writer, req proto.Request) {
	var args struct {
		Port  int    `json:"port"`
		Lease string `json:"lease,omitempty"`
	}
	if json.Unmarshal(req.Args, &args) != nil || args.Port < 1 || args.Port > 65535 || len(args.Lease) > 128 {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "bad_request", Message: "a TCP port between 1 and 65535 is needed", Hint: "Pass a valid port number."},
		})
		return
	}
	// Hold policyMu across the policy check and grant creation using the same
	// lock order as policy mutations -> syncPolicyPorts -> portMu.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if perr := s.checkPortGrantPolicy(args.Port); perr != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: perr})
		return
	}
	res, perr := s.grantPortLease(args.Port, args.Lease)
	resp := proto.Response{ID: req.ID, OK: perr == nil, Error: perr}
	if res != nil {
		resp.Result, _ = json.Marshal(res)
	}
	_ = w.WriteJSON(proto.TResponse, resp)
}

func (s *Supervisor) checkPortGrantPolicy(port int) *proto.Error {
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	dec := host.CheckPolicyManifest(&cp, api.PolicyCheckArgs{
		Door:   string(api.DoorPort),
		Target: strconv.Itoa(port),
	})
	if dec.Action != "deny" || dec.IsUnknown {
		return nil
	}
	if dec.Locked {
		return &proto.Error{
			Code:    "policy_locked",
			Message: fmt.Sprintf("port %d is denied by %s", port, dec.Layer),
			Hint:    "Check the lock in your config with " + brand.Name + " policy ls.",
		}
	}
	hint := "Check the port policy with " + brand.Name + " policy ls."
	if dec.RuleID != "" {
		hint = fmt.Sprintf("Remove the deny rule with %s policy rm %s.", brand.Name, dec.RuleID)
	}
	return &proto.Error{
		Code:    "policy_denied",
		Message: fmt.Sprintf("port %d is denied by %s", port, dec.Layer),
		Hint:    hint,
	}
}

func (s *Supervisor) handlePortRevoke(w *proto.Writer, req proto.Request) {
	var args struct {
		Port  int    `json:"port"`
		Lease string `json:"lease,omitempty"`
	}
	if json.Unmarshal(req.Args, &args) != nil || args.Port < 1 || args.Port > 65535 || len(args.Lease) > 128 {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "bad_request", Message: "a TCP port between 1 and 65535 is needed", Hint: "Pass a valid port number."},
		})
		return
	}
	revoked := s.revokePortLease(args.Port, args.Lease)
	res, _ := json.Marshal(api.PortRevokeResult{Port: args.Port, Revoked: revoked})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) grantPort(port int) (*api.PortGrantResult, *proto.Error) {
	return s.grantPortLease(port, "")
}

func (s *Supervisor) grantPortLease(port int, lease string) (*api.PortGrantResult, *proto.Error) {
	return s.openPortGrant(port, true, lease, false, true)
}

func (s *Supervisor) openPortGrant(port int, fromRPC bool, lease string, fromPolicy, persist bool) (*api.PortGrantResult, *proto.Error) {
	s.portMu.Lock()
	if s.portsClosed {
		s.portMu.Unlock()
		return nil, &proto.Error{Code: "session_gone", Message: "the session is stopping", Hint: "Start or resume the session first."}
	}
	if existing, ok := s.portGrants[port]; ok {
		if fromRPC {
			if lease != "" {
				if existing.rpcLeases == nil {
					existing.rpcLeases = map[string]struct{}{}
				}
				existing.rpcLeases[lease] = struct{}{}
			} else {
				existing.fromRPC = true
			}
		}
		if fromPolicy {
			existing.fromPolicy = true
		}
		sock := existing.socket
		s.portMu.Unlock()
		return &api.PortGrantResult{Port: port, Socket: sock, AlreadyGranted: true, Lease: lease}, nil
	}
	dir := paths.PortDir(s.id)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		s.portMu.Unlock()
		return nil, &proto.Error{Code: "error", Message: err.Error(), Hint: "Check permissions on the runtime folder."}
	}
	sock := paths.PortSocket(s.id, port)
	ln, err := host.ListenPrivate(sock, "the port forward socket")
	if err != nil {
		s.portMu.Unlock()
		return nil, &proto.Error{Code: "error", Message: err.Error(), Hint: "Check the runtime folder and try again."}
	}
	first := !s.hadPortForward
	s.hadPortForward = true
	var leases map[string]struct{}
	if fromRPC && lease != "" {
		leases = map[string]struct{}{lease: {}}
	}
	g := &portGrant{
		port:       port,
		socket:     sock,
		ln:         ln,
		done:       make(chan struct{}),
		fromRPC:    fromRPC && lease == "",
		rpcLeases:  leases,
		fromPolicy: fromPolicy,
		conns:      map[net.Conn]struct{}{},
	}
	s.portGrants[port] = g
	granted := s.grantedPortsLocked()
	s.wg.Add(1)
	go s.servePortGrant(g)
	s.portMu.Unlock()

	s.saveGrantedPorts(granted, persist)
	s.audit.Record(AuditEntry{Event: "port_grant", Session: s.id, Detail: fmt.Sprintf("port %d", port)})
	return &api.PortGrantResult{Port: port, Socket: sock, FirstForward: first, Lease: lease}, nil
}

func (s *Supervisor) revokePort(port int) bool {
	return s.revokePortLease(port, "")
}

func (s *Supervisor) revokePortLease(port int, lease string) bool {
	s.portMu.Lock()
	g, ok := s.portGrants[port]
	if !ok {
		s.portMu.Unlock()
		return false
	}
	if lease != "" {
		delete(g.rpcLeases, lease)
	} else {
		g.fromRPC = false
	}
	if g.fromPolicy || g.hasRPC() {
		s.portMu.Unlock()
		return false
	}
	delete(s.portGrants, port)
	empty := len(s.portGrants) == 0
	granted := s.grantedPortsLocked()
	s.portMu.Unlock()

	s.finishPortRevoke(port, g, empty, granted, true)
	return true
}

func (s *Supervisor) forceRevokePort(port int, persist bool) {
	s.portMu.Lock()
	g, ok := s.portGrants[port]
	if !ok {
		s.portMu.Unlock()
		return
	}
	delete(s.portGrants, port)
	empty := len(s.portGrants) == 0
	granted := s.grantedPortsLocked()
	s.portMu.Unlock()

	s.finishPortRevoke(port, g, empty, granted, persist)
}

func (s *Supervisor) finishPortRevoke(port int, g *portGrant, empty bool, granted []int, persist bool) {
	g.closeAll()
	<-g.done
	if empty {
		_ = os.Remove(paths.PortDir(s.id))
	}
	s.saveGrantedPorts(granted, persist)
	s.audit.Record(AuditEntry{Event: "port_revoke", Session: s.id, Detail: fmt.Sprintf("port %d", port)})
}

// syncPolicyPorts reconciles supervisor port grants with m's merged policy
// (spec 7.4, 17.7): every port allowed by policy is granted so SSH direct-tcpip
// forwards and `ports` see it, while policy-only grants whose rule was removed
// or paused by lockdown (or any grant explicitly denied by policy) are revoked
// immediately, closing active channels.
func (s *Supervisor) syncPolicyPorts(m *host.Manifest, persist bool) {
	if m == nil {
		return
	}
	allowedList := host.PolicyAllowedPorts(m)
	allowed := make(map[int]bool, len(allowedList))
	for _, p := range allowedList {
		allowed[p] = true
		if _, perr := s.openPortGrant(p, false, "", true, persist); perr != nil {
			s.log.Warn("policy port grant failed", "port", p, "err", perr.Message)
		}
	}

	s.portMu.Lock()
	if s.portsClosed {
		s.portMu.Unlock()
		return
	}
	var checkPorts []int
	for p := range s.portGrants {
		if !allowed[p] {
			checkPorts = append(checkPorts, p)
		}
	}
	s.portMu.Unlock()

	var toRevoke []int
	for _, p := range checkPorts {
		dec := host.CheckPolicyManifest(m, api.PolicyCheckArgs{
			Door:   string(api.DoorPort),
			Target: strconv.Itoa(p),
		})
		explicitDeny := dec.Action == "deny" && !dec.IsUnknown

		s.portMu.Lock()
		if g, ok := s.portGrants[p]; ok {
			if explicitDeny {
				toRevoke = append(toRevoke, p)
			} else if g.fromPolicy {
				g.fromPolicy = false
				if !g.hasRPC() {
					toRevoke = append(toRevoke, p)
				}
			}
		}
		s.portMu.Unlock()
	}
	for _, p := range toRevoke {
		s.forceRevokePort(p, persist)
	}
}

func (s *Supervisor) closeAllPorts() {
	s.portMu.Lock()
	if s.portsClosed {
		s.portMu.Unlock()
		return
	}
	s.portsClosed = true
	grants := make([]*portGrant, 0, len(s.portGrants))
	for _, g := range s.portGrants {
		grants = append(grants, g)
	}
	s.portGrants = map[int]*portGrant{}
	s.portMu.Unlock()

	for _, g := range grants {
		g.closeAll()
		<-g.done
	}
	_ = os.RemoveAll(paths.PortDir(s.id))
}

func (s *Supervisor) servePortGrant(g *portGrant) {
	defer s.wg.Done()
	defer close(g.done)
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		if !s.fullPeer(conn) {
			_ = conn.Close()
			s.audit.Record(AuditEntry{Event: "port_refused", Session: s.id, Detail: fmt.Sprintf("port %d peer inside session", g.port)})
			continue
		}
		if !g.track(conn) {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer g.untrack(c)
			s.relayPortConn(g, c)
		}(conn)
	}
}

func (s *Supervisor) relayPortConn(g *portGrant, conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), portStreamOpenTimeout)
	st, err := s.link.Open(ctx, link.KindPort, guest.PortHeader{Port: g.port})
	cancel()
	if err != nil {
		s.log.Warn("open guest port stream failed", "port", g.port, "err", err)
		return
	}
	if !g.trackStream(st) {
		_ = st.CloseRefused()
		return
	}
	defer g.untrackStream(st)
	defer st.Close()
	s.audit.Record(AuditEntry{Event: "port_connect", Session: s.id, Detail: fmt.Sprintf("port %d", g.port)})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(st, conn)
	}()
	go func() {
		defer wg.Done()
		copyOneWay(conn, st)
	}()
	wg.Wait()
}

// grantedPortsLocked returns active granted ports sorted ascending. Caller holds s.portMu.
func (s *Supervisor) grantedPortsLocked() []int {
	if len(s.portGrants) == 0 {
		return nil
	}
	out := make([]int, 0, len(s.portGrants))
	for p := range s.portGrants {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (s *Supervisor) saveGrantedPorts(ports []int, persist bool) {
	s.mu.Lock()
	s.m.GrantedPorts = ports
	s.mu.Unlock()
	if !persist {
		return
	}
	if err := s.save(false); err != nil {
		s.log.Warn("manifest not saved after port grant change", "err", err)
	}
}

func copyOneWay(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
