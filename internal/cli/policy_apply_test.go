package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

type staticTestResolver struct{ addr netip.Addr }

func (r staticTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}

type liveTestSandbox struct {
	mu       sync.Mutex
	manifest *host.Manifest
	srv      *egress.Server
	proxySrv *httptest.Server
	logs     []api.PolicyLogEntry
}

type liveTestHost struct {
	name           string
	blocked        atomic.Bool
	lockdown       atomic.Bool
	failReplace    atomic.Bool
	failPolicyList atomic.Bool

	mu         sync.Mutex
	sandboxes  map[string]*liveTestSandbox
	replaceOps int
	lockOps    int
}

func newLiveTestHost(name string) *liveTestHost {
	return &liveTestHost{
		name:      name,
		sandboxes: map[string]*liveTestSandbox{},
	}
}

func (h *liveTestHost) addSandbox(t *testing.T, id, name string, layers []api.Layer, upPort int) *liveTestSandbox {
	t.Helper()
	pol, err := grant.Merge(layers, grant.MergeOptions{Floor: "process", Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	tomlDoc := grant.BuildEgressTOML(pol, name, "claude")
	cfg, err := egress.ParsePolicy([]byte(tomlDoc))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := egress.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	addrs, err := egress.NewAddressPolicy()
	if err != nil {
		t.Fatalf("NewAddressPolicy: %v", err)
	}
	dialer := egress.NewSafeDialer(addrs, eng)
	if upPort > 0 {
		dialer.Resolver = staticTestResolver{addr: netip.MustParseAddr("198.51.100.30")}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
		}
	}
	srv, err := egress.NewServer(egress.ServerOptions{Engine: eng, Addrs: addrs, Dialer: dialer})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	var ps *httptest.Server
	if upPort > 0 {
		ps = httptest.NewServer(srv)
		t.Cleanup(ps.Close)
	}

	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      name,
		CreatedAt: time.Now().UTC().Add(-time.Minute),
		Agent:     host.AgentInfo{Kind: "claude"},
		Cwd:       "/work",
		Status:    host.Status{State: host.StateWorking, Since: time.Now().UTC().Add(-30 * time.Second)},
		Layers:    pol.Layers,
		Policy:    pol,
		Wall: &host.WallRecord{
			Level:      api.LevelProcess,
			Driver:     "bwrap",
			Floor:      api.LevelProcess,
			Preset:     pol.Sandbox.Preset,
			Unknown:    pol.Network.Unknown,
			NetworkLAN: pol.Network.LAN,
			PolicyTOML: tomlDoc,
		},
	}
	sb := &liveTestSandbox{manifest: m, srv: srv, proxySrv: ps}
	h.mu.Lock()
	h.sandboxes[id] = sb
	h.mu.Unlock()
	return sb
}

func (h *liveTestHost) ReachHint() string { return "check fake host " + h.name }

func (h *liveTestHost) Run(_ context.Context, remote string, stdin io.Reader) ([]byte, error) {
	if h.blocked.Load() {
		return nil, errors.New("ssh connection refused (blocked by test)")
	}
	if stdin != nil {
		_, _ = io.Copy(io.Discard, stdin)
	}
	if strings.Contains(remote, "uname -sm") {
		return []byte("Linux amd64\n__HELPER_PRESENT__\n"), nil
	}
	return nil, nil
}

type testPipeProc struct {
	in   *io.PipeWriter
	out  *io.PipeReader
	done chan struct{}
}

func (p *testPipeProc) Stdin() io.WriteCloser { return p.in }
func (p *testPipeProc) Stdout() io.Reader     { return p.out }
func (p *testPipeProc) Stderr() string        { return "" }
func (p *testPipeProc) Wait() error           { <-p.done; return nil }
func (p *testPipeProc) Kill() {
	_ = p.in.CloseWithError(errors.New("killed"))
	_ = p.out.CloseWithError(errors.New("killed"))
}

func (h *liveTestHost) Start(_ context.Context, _ string) (client.Proc, error) {
	if h.blocked.Load() {
		return nil, errors.New("ssh connection refused (blocked by test)")
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &testPipeProc{in: inW, out: outR, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		h.serveBridge(inR, outW)
		_ = outW.Close()
		_ = inR.Close()
	}()
	return p, nil
}

func (h *liveTestHost) serveBridge(in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
	w := proto.NewWriter(out)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return
	}
	_ = w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "bridge",
		Features: []string{api.FeaturePolicy, api.FeaturePolicyCheck, api.FeaturePolicyReplace, api.FeaturePolicyLog},
	})
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TPing:
			_ = w.Write(proto.TPong, nil)
		case proto.TRequest:
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				return
			}
			_ = w.WriteJSON(proto.TResponse, h.handleReq(req))
		default:
			// Ignore other frame types in this test bridge.
		}
	}
}

func (h *liveTestHost) handleReq(req proto.Request) proto.Response {
	okResp := func(v any) proto.Response {
		b, _ := json.Marshal(v)
		return proto.Response{ID: req.ID, OK: true, Result: b}
	}
	errResp := func(err error) proto.Response {
		var pe *proto.Error
		if errors.As(err, &pe) && pe != nil {
			return proto.Response{ID: req.ID, Error: pe}
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "error", Message: err.Error(), Hint: "Try again."}}
	}
	switch req.Op {
	case api.OpLs:
		h.mu.Lock()
		list := make([]api.SessionInfo, 0, len(h.sandboxes))
		for _, sb := range h.sandboxes {
			sb.mu.Lock()
			m := sb.manifest
			wi := &api.WallInfo{
				Level:  m.Wall.Level,
				Driver: m.Wall.Driver,
				Floor:  m.Wall.Floor,
				Preset: m.Wall.Preset,
			}
			if m.Policy != nil && m.Policy.Sandbox.Wall != "" && m.Policy.Sandbox.Wall != "auto" && m.Policy.Sandbox.Wall != m.Wall.Level {
				wi.NextLevel = m.Policy.Sandbox.Wall
			}
			info := api.SessionInfo{
				ID:           m.ID,
				Name:         m.Name,
				Agent:        m.Agent.Kind,
				Cwd:          m.Cwd,
				State:        m.Status.State,
				Since:        m.Status.Since,
				CreatedAt:    m.CreatedAt,
				Alive:        true,
				Wall:         wi,
				LayersHash:   m.Policy.LayersHash,
				Lockdown:     grant.HasLockdownLayer(m.Layers),
				Unknown:      m.Wall.Unknown,
				Profile:      m.Wall.Profile,
				Repo:         m.Wall.Repo,
				RepoSections: slices.Clone(m.RepoSections),
			}
			sb.mu.Unlock()
			list = append(list, info)
		}
		h.mu.Unlock()
		return okResp(list)

	case api.OpPolicyLs:
		if h.failPolicyList.Load() {
			return errResp(&proto.Error{Code: "holder_error", Message: "policy list failed by test"})
		}
		var a api.PolicyListArgs
		_ = json.Unmarshal(req.Args, &a)
		sb := h.getSandbox(a.ID)
		if sb == nil {
			return errResp(&proto.Error{Code: "not_found", Message: "no session " + a.ID})
		}
		sb.mu.Lock()
		snap, err := host.EnrichPolicySnapshot(sb.srv.Holds.Snapshot(), sb.manifest)
		sb.mu.Unlock()
		if err != nil {
			return errResp(err)
		}
		return okResp(snap)

	case api.OpPolicyAdd:
		var a api.PolicyAddArgs
		_ = json.Unmarshal(req.Args, &a)
		sb := h.getSandbox(a.ID)
		if sb == nil {
			return errResp(&proto.Error{Code: "not_found", Message: "no session " + a.ID})
		}
		sb.mu.Lock()
		defer sb.mu.Unlock()
		rule, tomlDoc, err := host.ApplySessionRuleToManifest(sb.manifest, a)
		if err != nil {
			return errResp(err)
		}
		cfg, perr := egress.ParsePolicy([]byte(tomlDoc))
		if perr != nil {
			return errResp(perr)
		}
		if rerr := sb.srv.ReloadPolicy(cfg); rerr != nil {
			return errResp(rerr)
		}
		snap, err := host.EnrichPolicySnapshot(sb.srv.Holds.Snapshot(), sb.manifest)
		if err != nil {
			return errResp(err)
		}
		return okResp(api.PolicyRuleResult{Rule: rule, When: "now", Snapshot: snap})

	case api.OpPolicyReplace:
		var a api.PolicyReplaceArgs
		_ = json.Unmarshal(req.Args, &a)
		h.mu.Lock()
		h.replaceOps++
		sb := h.sandboxes[a.ID]
		h.mu.Unlock()
		if h.failReplace.Load() {
			return errResp(&proto.Error{Code: "replace_failed", Message: "replace failed by test"})
		}
		if sb == nil {
			return errResp(&proto.Error{Code: "not_found", Message: "no session " + a.ID})
		}
		res, err := sb.applyReplace(a)
		if err != nil {
			return errResp(err)
		}
		return okResp(res)

	case api.OpPolicyLockdown:
		var a api.PolicyLockdownArgs
		_ = json.Unmarshal(req.Args, &a)
		h.lockdown.Store(a.Enable)
		h.mu.Lock()
		h.lockOps++
		sbs := make([]*liveTestSandbox, 0, len(h.sandboxes))
		for _, sb := range h.sandboxes {
			sbs = append(sbs, sb)
		}
		h.mu.Unlock()
		res := api.PolicyLockdownResult{Enabled: a.Enable}
		for _, sb := range sbs {
			en := a.Enable
			if _, err := sb.applyReplace(api.PolicyReplaceArgs{ID: sb.manifest.ID, Lockdown: &en}); err != nil {
				res.Failed = append(res.Failed, sb.manifest.ID)
			} else {
				res.Updated = append(res.Updated, sb.manifest.ID)
			}
		}
		return okResp(res)

	case api.OpPolicyLog:
		var a api.PolicyLogArgs
		_ = json.Unmarshal(req.Args, &a)
		sb := h.getSandbox(a.ID)
		if sb == nil {
			return errResp(&proto.Error{Code: "not_found", Message: "no session " + a.ID})
		}
		sb.mu.Lock()
		entries := append([]api.PolicyLogEntry(nil), sb.logs...)
		sb.mu.Unlock()
		return okResp(api.PolicyLogResult{Session: a.ID, Entries: entries})

	default:
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "unknown_op", Message: "unknown " + req.Op}}
	}
}

func (h *liveTestHost) getSandbox(id string) *liveTestSandbox {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sandboxes[id]
}

func (sb *liveTestSandbox) applyReplace(a api.PolicyReplaceArgs) (api.PolicyReplaceResult, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	nextStart, tomlDoc, err := host.ReplaceConfigLayersInManifest(sb.manifest, a)
	if err != nil {
		return api.PolicyReplaceResult{}, err
	}
	cfg, err := egress.ParsePolicy([]byte(tomlDoc))
	if err != nil {
		return api.PolicyReplaceResult{}, err
	}
	if err := sb.srv.ReloadPolicy(cfg); err != nil {
		return api.PolicyReplaceResult{}, err
	}
	snap, err := host.EnrichPolicySnapshot(sb.srv.Holds.Snapshot(), sb.manifest)
	if err != nil {
		return api.PolicyReplaceResult{}, err
	}
	return api.PolicyReplaceResult{
		ID:         sb.manifest.ID,
		LayersHash: sb.manifest.Policy.LayersHash,
		NextStart:  nextStart,
		Lockdown:   grant.HasLockdownLayer(sb.manifest.Layers),
		Snapshot:   snap,
	}, nil
}

func registerMultiLiveHosts(t *testing.T, liveHosts ...*liveTestHost) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")

	provName := "livepol-" + strings.ReplaceAll(t.Name(), "/", "-")
	byName := map[string]*liveTestHost{}
	saved := make([]client.Host, 0, len(liveHosts))
	for _, lh := range liveHosts {
		byName[lh.name] = lh
		saved = append(saved, client.Host{
			Name:    lh.name,
			Machine: &client.Machine{Provider: provName, ID: lh.name},
		})
	}
	client.RegisterProvider(provName, func(h client.Host) (client.Lifecycle, error) {
		lh, ok := byName[h.Name]
		if !ok {
			return nil, fmt.Errorf("unknown test host %q", h.Name)
		}
		return clienttest.NewMachine(client.MachineRunning, lh), nil
	})
	if err := client.SaveHosts(context.Background(), saved); err != nil {
		t.Fatalf("SaveHosts: %v", err)
	}
}

func TestPolicyDenyAll10Sandboxes3HostsWithin2sAndClosesStream(t *testing.T) {
	// Echo TCP server representing x.example.com:9000.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	echoPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	h1, h2, h3 := newLiveTestHost("h1"), newLiveTestHost("h2"), newLiveTestHost("h3")
	registerMultiLiveHosts(t, h1, h2, h3)

	// Write initial open config.toml so hashes match before policy deny --all.
	writeConfigFiles(t, "[sandbox]\npreset = \"open\"\n[network]\nunknown = \"allow\"\n", "")
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict: %v", err)
	}

	var allSandboxes []*liveTestSandbox
	counts := []struct {
		h      *liveTestHost
		prefix string
		n      int
	}{{h1, "aaa", 4}, {h2, "bbb", 3}, {h3, "ccc", 3}}
	for _, tc := range counts {
		ch := &client.Host{Name: tc.h.name}
		layers, _, _, err := client.BuildConfigLayers(s, ch, "", "", nil)
		if err != nil {
			t.Fatalf("BuildConfigLayers: %v", err)
		}
		for i := range tc.n {
			upPort := 0
			if tc.h == h1 && i == 0 {
				upPort = echoPort
			}
			id := fmt.Sprintf("%s%d", tc.prefix, i+2)
			sb := tc.h.addSandbox(t, id, id, layers, upPort)
			allSandboxes = append(allSandboxes, sb)
		}
	}

	// Open a live spliced stream to x.example.com:9000 on h1/h1s1.
	streamConn, err := net.Dial("tcp", allSandboxes[0].proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer streamConn.Close()
	_, _ = io.WriteString(streamConn, "CONNECT x.example.com:9000 HTTP/1.1\r\nHost: x.example.com:9000\r\n\r\n")
	br := bufio.NewReader(streamConn)
	if status, err := br.ReadString('\n'); err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(streamConn, "alive\n")
	if got, err := br.ReadString('\n'); err != nil || got != "alive\n" {
		t.Fatalf("initial echo = %q err=%v", got, err)
	}

	// Run `policy deny x.example.com --all` and verify < 2s across 10 sandboxes on 3 hosts.
	start := time.Now()
	_, errOut, code := mainRun(t, "policy", "deny", "x.example.com", "--all")
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("policy deny --all failed: code=%d err=%q", code, errOut)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("policy deny --all across 10 sandboxes on 3 hosts took %v, want <= 2s", elapsed)
	}

	// Every one of the 10 egress engines now refuses x.example.com.
	for i, sb := range allSandboxes {
		dec := sb.srv.Engine.Decide(egress.Request{Host: "x.example.com", Port: 443})
		if dec.Action != egress.ActionDeny {
			t.Errorf("sandbox %d (%s) decision for x.example.com = %+v, want deny", i, sb.manifest.ID, dec)
		}
	}

	// The open spliced stream to x.example.com closed immediately.
	_ = streamConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("open stream to x.example.com did not close after policy deny --all")
	}
}

func TestPolicyHandEditTildeApplyShowAndSessionRuleNoDrift(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	writeConfigFiles(t, "[sandbox]\nwall = \"process\"\npreset = \"balanced\"\n", "")
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatal(err)
	}
	layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sb := h1.addSandbox(t, "abc2", "work", layers, 0)

	// 1. Unchanged files -> ls shows no "~".
	lsOut, _, code := mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("initial ls: code=%d out:\n%s", code, lsOut)
	}

	// 2. Adding a rule --in the session leaves LayersHash unchanged -> still no "~".
	_, errOut, code := mainRun(t, "policy", "allow", "sess-only.example.com", "--in", "box/work")
	if code != 0 {
		t.Fatalf("policy allow --in: code=%d err=%q", code, errOut)
	}
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("ls after --in rule unexpectedly showed ~: code=%d out:\n%s", code, lsOut)
	}

	// 3. Hand edit config.toml (add deny + raise sandbox.wall to microvm).
	if err := os.WriteFile(client.SettingsPath(), []byte("[sandbox]\nwall = \"microvm\"\npreset = \"balanced\"\n[network]\ndeny = [\"hand-edited.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeReplace := h1.replaceOps
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || !strings.Contains(lsOut, "~") {
		t.Fatalf("ls after hand edit should show ~: code=%d out:\n%s", code, lsOut)
	}
	if h1.replaceOps != beforeReplace {
		t.Fatalf("ls sent %d policy.replace calls on hand edit alone, want 0", h1.replaceOps-beforeReplace)
	}

	// show names the changed layer ("all").
	showOut, _, code := mainRun(t, "show", "box/work")
	if code != 0 || !strings.Contains(showOut, "Policy changed") || !strings.Contains(showOut, "all") {
		t.Fatalf("show after hand edit missing changed layer: code=%d out:\n%s", code, showOut)
	}

	// policy apply --no-input without -y or --dry-run fails with exit 4 naming -y.
	if got, code := lineErr(t, "policy", "apply", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy apply --no-input: code=%d out=%q", code, got)
	}

	// policy apply --dry-run shows changes and sends nothing.
	dryOut, dryErr, code := mainRun(t, "policy", "apply", "--dry-run")
	if code != 0 || !strings.Contains(dryOut, "hand-edited.example.com") || !strings.Contains(dryOut, "at the next start") || !strings.Contains(dryErr, "Dry run") {
		t.Fatalf("policy apply --dry-run: code=%d out=%q err=%q", code, dryOut, dryErr)
	}
	if h1.replaceOps != beforeReplace {
		t.Fatalf("policy apply --dry-run unexpectedly sent policy.replace")
	}

	// policy apply -y pushes changes; running level stays process, show reports microvm at the next start, and ls clears ~.
	_, applyErr, code := mainRun(t, "policy", "apply", "-y")
	if code != 0 || !strings.Contains(applyErr, "Updated box/work") || !strings.Contains(applyErr, "sandbox.wall=microvm") {
		t.Fatalf("policy apply -y: code=%d err=%q", code, applyErr)
	}
	if sb.manifest.Wall.Level != api.LevelProcess {
		t.Errorf("running wall level changed to %q, want process", sb.manifest.Wall.Level)
	}
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("ls after policy apply still showed ~: code=%d out:\n%s", code, lsOut)
	}
	showOut, _, code = mainRun(t, "show", "box/work")
	if code != 0 || !strings.Contains(showOut, "process (microvm at the next start)") {
		t.Fatalf("show after wall raise missing 'at the next start': code=%d out:\n%s", code, showOut)
	}
}

func TestPolicyLockdownUnreachedPendingDrainAndConfirmOff(t *testing.T) {
	hOK := newLiveTestHost("box-ok")
	hDown := newLiveTestHost("box-down")
	hDown.blocked.Store(true)
	registerMultiLiveHosts(t, hOK, hDown)

	writeConfigFiles(t, "[sandbox]\npreset = \"open\"\n[network]\nallow = [\"broad.example.com\"]\nunknown = \"allow\"\n", "")
	s, _ := client.LoadSettingsRawStrict()
	mkLayers := func(name string) []api.Layer {
		ls, _, _, _ := client.BuildConfigLayers(s, &client.Host{Name: name}, "", "", nil)
		return append(ls, api.Layer{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				Allow: []string{"sess-allow.example.com"},
				Deny:  []string{"broad.example.com"},
			},
		})
	}
	sbOK := hOK.addSandbox(t, "a2b3", "ok-app", mkLayers("box-ok"), 0)
	sbDown := hDown.addSandbox(t, "c4d5", "down-app", mkLayers("box-down"), 0)

	// 1. With box-down blocked, policy lockdown fails with policy_unreached naming box-down.
	got, code := lineErr(t, "policy", "lockdown")
	if code != 1 || !strings.Contains(got, "box-down") {
		t.Fatalf("policy lockdown with blocked host: code=%d out=%q", code, got)
	}
	// Verify JSON error code is policy_unreached.
	_, jerr, jcode := mainRun(t, "policy", "lockdown", "--json")
	if jcode != 1 || !strings.Contains(jerr, `"policy_unreached"`) || !strings.Contains(jerr, "box-down") {
		t.Fatalf("policy lockdown --json error: code=%d err=%q", jcode, jerr)
	}
	// box-ok is locked down immediately: unknown denied, session allow paused, session deny holds!
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "random.example.org", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok unknown during lockdown = %+v, want deny", dec)
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "sess-allow.example.com", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok session allow during lockdown = %+v, want deny (paused)", dec)
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "broad.example.com", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok session deny on broad allow during lockdown = %+v, want deny", dec)
	}

	// 2. Lift the SSH block on box-down: next `ls` applies the lock layer there!
	hDown.blocked.Store(false)
	_, _, code = mainRun(t, "ls")
	if code != 0 {
		t.Fatalf("ls after unblocking box-down failed: code=%d", code)
	}
	if !hDown.lockdown.Load() {
		t.Fatal("next ls did not apply host lockdown on box-down")
	}
	if dec := sbDown.srv.Engine.Decide(egress.Request{Host: "random.example.org", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-down unknown after pending ls drain = %+v, want deny", dec)
	}

	// 3. policy lockdown --off without terminal or --confirm fails with lockdown_confirm (exit 4).
	_, jerr, jcode = mainRun(t, "policy", "lockdown", "--off", "--json")
	if jcode != 4 || !strings.Contains(jerr, `"lockdown_confirm"`) || !strings.Contains(jerr, "--confirm=lockdown") {
		t.Fatalf("policy lockdown --off --json: code=%d err=%q", jcode, jerr)
	}

	// 4. policy lockdown --off --confirm=lockdown lifts lockdown everywhere and restores session allows.
	_, errOut, code := mainRun(t, "policy", "lockdown", "--off", "--confirm=lockdown")
	if code != 0 || !strings.Contains(errOut, "Lockdown lifted") {
		t.Fatalf("policy lockdown --off --confirm=lockdown: code=%d err=%q", code, errOut)
	}
	if client.LaptopLockdownEnabled("box-ok") || hOK.lockdown.Load() || hDown.lockdown.Load() {
		t.Fatal("lockdown still active after --off --confirm=lockdown")
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "sess-allow.example.com", Port: 443}); dec.Action != egress.ActionAllow {
		t.Errorf("session allow after lifting lockdown = %+v, want allow", dec)
	}
}

func TestBrokenConfigTomlLSSendsNoLayers(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	h1.addSandbox(t, "def2", "work", []api.Layer{{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "open"}}}, 0)

	// Mark box as having pending layers AND corrupt config.toml.
	if err := client.MarkPolicyPending([]string{"box"}, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.SettingsPath(), []byte("[network\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, errOut, code := mainRun(t, "ls")
	if code != 0 {
		t.Fatalf("ls with broken config.toml exited %d: %q", code, errOut)
	}
	if !strings.Contains(errOut, "config.toml") {
		t.Errorf("ls with broken config.toml missing warning on stderr: %q", errOut)
	}
	if h1.replaceOps != 0 {
		t.Fatalf("ls with broken config.toml sent %d policy.replace ops, want 0", h1.replaceOps)
	}
}

func TestPolicyLearnSelectionDryRunNoInputAndPolicyEdit(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	writeConfigFiles(t, "[sandbox]\npreset = \"locked\"\n[network]\nunknown = \"allow\"\n", "")
	s, _ := client.LoadSettingsRawStrict()
	layers, _, _, _ := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
	sb := h1.addSandbox(t, "ghi2", "learn-sess", layers, 0)

	// Seed audit log entries: allow-unknown (3), classifier judge (2), held grant (1), and normal preset/deny (ignored).
	mkEv := func(ev egress.AuditEvent) api.PolicyLogEntry {
		b, _ := json.Marshal(ev)
		return api.PolicyLogEntry{Time: time.Now().UTC().Format(time.RFC3339), Event: "egress", Door: "net", Session: "ghi2", Detail: string(b)}
	}
	sb.logs = []api.PolicyLogEntry{
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "judge.second.example", Port: 443, Decision: "allow", Rule: "classify:judge"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "judge.second.example", Port: 443, Decision: "allow", Rule: "classifier:model"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "held.third.example", Port: 8443, Decision: "allow", Rule: "grant:held.third.example:8443"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "ignored.preset.example", Port: 443, Decision: "allow", Rule: "preset:balanced"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "denied.example", Port: 443, Decision: "deny", Rule: "unknown:deny"}),
	}

	// 1. --dry-run prints the 3 proposed hosts with counts and writes nothing.
	out, _, code := mainRun(t, "policy", "learn", "box/learn-sess", "--all", "--dry-run")
	if code != 0 {
		t.Fatalf("policy learn --dry-run failed: code=%d out=%q", code, out)
	}
	for _, want := range []string{"api.first.example", "3 flows", "judge.second.example", "2 flows", "held.third.example:8443", "1 flow"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy learn --dry-run missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ignored.preset.example") || strings.Contains(out, "denied.example") {
		t.Errorf("policy learn proposed non-learned host:\n%s", out)
	}

	// 2. --no-input without -y or --dry-run fails with exit 4 naming -y.
	if got, code := lineErr(t, "policy", "learn", "box/learn-sess", "--all", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy learn --no-input: code=%d out=%q", code, got)
	}

	// 3. Interactive pick on a pseudo-terminal selects ONLY the chosen rules (1 and 3, skipping 2).
	term := hosttest.NewTerminal(t, 80, 12)
	done := make(chan []learnedRule, 1)
	errCh := make(chan error, 1)
	props := extractLearnedRules(sb.logs)
	go func() {
		p := &prompter{in: term.TTY, out: term.TTY, on: true}
		sel, err := pickLearnedRulesWith(context.Background(), p, props, false)
		if err != nil {
			errCh <- err
			return
		}
		done <- sel
	}()
	term.WaitFor("Pick rules to write")
	term.Type("1,3\r")
	select {
	case err := <-errCh:
		t.Fatalf("interactive learn prompt error: %v", err)
	case sel := <-done:
		if len(sel) != 2 || sel[0].Target != "api.first.example" || sel[1].Target != "held.third.example:8443" {
			t.Fatalf("interactive pick = %+v, want [api.first.example, held.third.example:8443]", sel)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interactive learn prompt timed out")
	}

	// 4. -y writes all 3 rules to config.toml and pushes live to box/learn-sess.
	_, errOut, code := mainRun(t, "policy", "learn", "box/learn-sess", "--all", "-y")
	if code != 0 || !strings.Contains(errOut, "Wrote 3 rules") {
		t.Fatalf("policy learn -y: code=%d err=%q", code, errOut)
	}
	rawCfg, _ := os.ReadFile(client.SettingsPath())
	for _, want := range []string{"api.first.example", "judge.second.example", "held.third.example:8443"} {
		if !strings.Contains(string(rawCfg), want) {
			t.Errorf("config.toml missing learned rule %q:\n%s", want, rawCfg)
		}
	}

	// 5. policy edit opens $EDITOR, runs config check, and previews policy apply --dry-run.
	edScript := filepath.Join(t.TempDir(), "fake-editor")
	clienttest.WriteScript(t, edScript, "#!/bin/sh\nawk '/^\\[network\\]$/ { print; print \"deny = [\\\"edited-in-editor.example\\\"]\"; next } { print }' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", edScript)
	editOut, editErr, code := mainRun(t, "policy", "edit", "--all")
	if code != 0 {
		t.Fatalf("policy edit --all failed: code=%d out=%q err=%q", code, editOut, editErr)
	}
	if !strings.Contains(editOut, "edited-in-editor.example") || !strings.Contains(editErr, "Dry run") {
		t.Errorf("policy edit output missing dry-run preview: out=%q err=%q", editOut, editErr)
	}
}

func TestPolicyApplyDryRunAndUnconfirmedDoNotWritePending(t *testing.T) {
	hDown := newLiveTestHost("box-offline")
	hDown.blocked.Store(true)
	registerMultiLiveHosts(t, hDown)
	writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")

	// 1. policy apply --dry-run must NOT mutate policy-pending.json.
	_, errOut, code := mainRun(t, "policy", "apply", "--dry-run")
	if code != 0 || !strings.Contains(errOut, "box-offline") {
		t.Fatalf("policy apply --dry-run: code=%d err=%q", code, errOut)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || len(pf.Hosts) != 0 {
		t.Fatalf("policy apply --dry-run wrote policy-pending.json: %+v err=%v", pf.Hosts, err)
	}

	// 2. policy apply --no-input without -y fails exit 4 and writes NO policy-pending.json.
	if got, code := lineErr(t, "policy", "apply", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy apply --no-input with unreachable host: code=%d out=%q", code, got)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || len(pf.Hosts) != 0 {
		t.Fatalf("unconfirmed policy apply wrote policy-pending.json: %+v err=%v", pf.Hosts, err)
	}

	// 3. policy apply -y confirms queuing policy-pending.json for the offline host.
	_, errOut, code = mainRun(t, "policy", "apply", "-y")
	if code != 0 || !strings.Contains(errOut, "box-offline") {
		t.Fatalf("policy apply -y with unreachable host: code=%d err=%q", code, errOut)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || !pf.Hosts["box-offline"].Layers {
		t.Fatalf("confirmed policy apply -y did not queue box-offline: %+v err=%v", pf.Hosts, err)
	}
}

func TestPolicyPushFailurePendingErrorAndPolicyListError(t *testing.T) {
	t.Run("live push failure reported in JSON and exits non-zero", func(t *testing.T) {
		h1 := newLiveTestHost("box")
		h1.failReplace.Store(true)
		registerMultiLiveHosts(t, h1)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		s, err := client.LoadSettingsRawStrict()
		if err != nil {
			t.Fatal(err)
		}
		layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		h1.addSandbox(t, "f2a3", "app", layers, 0)

		out, errOut, code := mainRun(t, "policy", "allow", "fail-push.example.com", "--all", "--json")
		if code == 0 {
			t.Fatalf("policy allow --all --json with failing replace exited 0: out=%q err=%q", out, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("unmarshal JSON %q: %v", out, err)
		}
		failed, _ := doc["failed"].([]any)
		if len(failed) != 1 {
			t.Fatalf("expected 1 failed sandbox in JSON, got %+v", doc)
		}

		// Text mode also exits non-zero and reports the failure.
		_, errOut, code = mainRun(t, "policy", "deny", "fail-text.example.com", "--all")
		if code == 0 || !strings.Contains(errOut, "replace failed by test") {
			t.Fatalf("policy deny --all text mode: code=%d err=%q", code, errOut)
		}

		// policy apply -y --json also exits non-zero when replace fails.
		out, errOut, code = mainRun(t, "policy", "apply", "-y", "--json")
		if code == 0 {
			t.Fatalf("policy apply -y --json with failing replace exited 0: out=%q err=%q", out, errOut)
		}
		var applyDoc map[string]any
		if err := json.Unmarshal([]byte(out), &applyDoc); err != nil {
			t.Fatalf("unmarshal apply JSON %q: %v", out, err)
		}
		if af, _ := applyDoc["failed"].([]any); len(af) != 1 {
			t.Fatalf("expected 1 failed sandbox in policy apply JSON, got %+v", applyDoc)
		}
	})

	t.Run("pending-file persistence error fails closed", func(t *testing.T) {
		hDown := newLiveTestHost("box-offline")
		hDown.blocked.Store(true)
		registerMultiLiveHosts(t, hDown)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		// Block policy-pending.json by creating a directory at its path.
		if err := os.MkdirAll(client.PolicyPendingPath(), 0o700); err != nil {
			t.Fatal(err)
		}

		// policy allow --all must not swallow PushPolicyToHosts pending-write error.
		_, errOut, code := mainRun(t, "policy", "allow", "pending-err.example.com", "--all")
		if code == 0 {
			t.Fatalf("policy allow --all succeeded despite EISDIR pending file: err=%q", errOut)
		}

		// policy apply -y with no reachable diffs must fail closed when MarkPolicyPending fails.
		_, errOut, code = mainRun(t, "policy", "apply", "-y")
		if code == 0 || strings.Contains(errOut, "will apply at next contact") {
			t.Fatalf("policy apply -y did not fail closed on pending-file error: code=%d err=%q", code, errOut)
		}
	})

	t.Run("PolicyList error marks host unreached instead of fabricating diff", func(t *testing.T) {
		h1 := newLiveTestHost("box")
		h1.failPolicyList.Store(true)
		registerMultiLiveHosts(t, h1)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		s, err := client.LoadSettingsRawStrict()
		if err != nil {
			t.Fatal(err)
		}
		layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		h1.addSandbox(t, "p2k3", "app", layers, 0)
		// Cause drift in config.toml so collectOneHostPolicyDiffs queries PolicyList.
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"drifted.example.com\"]\n", "")

		out, errOut, code := mainRun(t, "policy", "apply", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("policy apply --dry-run --json: code=%d out=%q err=%q", code, out, errOut)
		}
		var doc struct {
			Changes   []map[string]any `json:"changes"`
			Unreached []string         `json:"unreached"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("unmarshal JSON %q: %v", out, err)
		}
		if len(doc.Changes) != 0 || !slices.Equal(doc.Unreached, []string{"box"}) {
			t.Fatalf("PolicyList error fabricated diffs: changes=%+v unreached=%v", doc.Changes, doc.Unreached)
		}
	})
}
