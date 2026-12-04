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
