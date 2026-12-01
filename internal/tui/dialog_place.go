package tui

import (
	"context"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
)

type factsConn interface {
	HasFeature(string) bool
	Facts(context.Context) (api.HostFacts, error)
}

type capProbeConn interface {
	HasFeature(string) bool
	CapProbe(context.Context, string) (api.CapProbe, error)
}

func autoAgentChoices(m *Model) []agentChoice {
	have := map[string]bool{"shell": true}
	for _, hc := range m.hosts {
		if hc.info == nil {
			continue
		}
		for k := range hc.info.Agents {
			have[k] = true
		}
	}
	var on, off []agentChoice
	for _, a := range agents.All() {
		if have[a.Kind] {
			on = append(on, agentChoice{a.Kind, true})
		} else {
			off = append(off, agentChoice{a.Kind, false})
		}
	}
	on = append(on, agentChoice{otherAgent, true})
	return append(on, off...)
}

type autoPlacedMsg struct {
	req   startReq
	host  string
	resID string
	err   error
}

// startAutoSession picks the best connected host via client.Filter + client.Rank
// (isolation spec 14.10.5) and starts the session on it with placed_by="auto".
func (m *Model) startAutoSession(r startReq) tea.Cmd {
	if err := client.CheckSessionName(r.args.Name); err != nil {
		return func() tea.Msg { return startedMsg{startReq: r, err: err} }
	}
	s, warnCmd := m.refreshSettings()
	if r.autoAttempt == 0 {
		r.autoWall = r.args.Wall
	}
	minLevel, err := client.ResolveAutoMinLevel(s, r.autoWall)
	if err != nil {
		return tea.Batch(warnCmd, func() tea.Msg { return startedMsg{startReq: r, err: err} })
	}

	type snap struct {
		host     client.Host
		online   bool
		conn     Conn
		info     *client.HostInfo
		sessions []client.Session
		rtt      time.Duration
	}
	snaps := make([]snap, 0, len(m.hosts))
	hosts := make([]client.Host, 0, len(m.hosts))
	for _, hc := range m.hosts {
		hosts = append(hosts, hc.host)
		snaps = append(snaps, snap{
			host:     hc.host,
			online:   hc.online(),
			conn:     hc.conn,
			info:     hc.info,
			sessions: append([]client.Session(nil), hc.sessions...),
			rtt:      hc.rtt.mid,
		})
	}
	need, err := autoLauncherNeed(s, r.args.Agent, minLevel)
	if err != nil {
		return tea.Batch(warnCmd, func() tea.Msg { return startedMsg{startReq: r, err: err} })
	}
	reqSecrets, err := autoLauncherSecrets(s, r.args, minLevel)
	if err != nil {
		return tea.Batch(warnCmd, func() tea.Msg { return startedMsg{startReq: r, err: err} })
	}
	req := client.PlaceRequest{
		Settings: s,
		Need:     need,
		Secrets:  reqSecrets,
		Exclude:  r.autoTried,
	}
	store := m.eng.Store()

	return tea.Batch(warnCmd, m.bgCmd(func(ctx context.Context) tea.Msg {
		byName := make(map[string]snap, len(snaps))
		for _, sn := range snaps {
			byName[sn.host.Name] = sn
		}
		out, perr := client.Place(client.WithStore(ctx, store), hosts, req, client.PlaceHooks{
			FetchFacts: func(fctx context.Context, pool []client.Host, deadline time.Duration) map[string]client.FactsResult {
				const maxWorkers = 8
				res := make(map[string]client.FactsResult, len(pool))
				var mu sync.Mutex
				var wg sync.WaitGroup
				sem := make(chan struct{}, maxWorkers)
				for _, ph := range pool {
					sn, ok := byName[ph.Name]
					if !ok || !sn.online || sn.conn == nil {
						mu.Lock()
						res[ph.Name] = client.FactsResult{Host: ph, Err: offlineErr(&hostConn{host: ph})}
						mu.Unlock()
						continue
					}
					wg.Add(1)
					go func(ph client.Host, sn snap) {
						defer wg.Done()
						select {
						case sem <- struct{}{}:
							defer func() { <-sem }()
						case <-fctx.Done():
							mu.Lock()
							res[ph.Name] = client.FactsResult{Host: ph, Err: fctx.Err()}
							mu.Unlock()
							return
						}
						f, rtt, ferr := launcherHostFacts(fctx, sn.host, sn.conn, sn.info, sn.sessions, sn.rtt, deadline)
						mu.Lock()
						if ferr != nil {
							res[ph.Name] = client.FactsResult{Host: ph, RTT: rtt, Err: ferr}
						} else {
							res[ph.Name] = client.FactsResult{Host: ph, Facts: &f, RTT: rtt, Awake: true}
						}
						mu.Unlock()
					}(ph, sn)
				}
				wg.Wait()
				return res
			},
		})
		if perr != nil {
			return autoPlacedMsg{req: r, err: perr}
		}
		r.args.PlacedBy = client.HostAuto
		r.args.PlaceReason = out.Chosen.Reason
		chosenNeed := out.Chosen.Need
		if chosenNeed.Memory == 0 && chosenNeed.MinLevel == "" {
			chosenNeed = need
		}
		r.args.Need = &chosenNeed
		r.args.Wall = client.ResolveAutoStartWall(out.Chosen, need)
		r.resID = out.ReservationID
		r.autoAttempt++
		return autoPlacedMsg{req: r, host: out.Chosen.Host.Name, resID: out.ReservationID}
	}))
}

func autoLauncherSecrets(s client.Settings, args client.NewArgs, minLevel string) ([]string, error) {
	secretNames := client.GatewaySecretNames(s, client.Host{}, args.Agent, minLevel, s.Sandbox.Secrets, args.ExposedSecrets)
	sshKeys, err := client.MergeSSHKeyLayers(s.Sandbox.SSHKeys, nil, args.SSHKeys)
	if err != nil {
		return nil, err
	}
	if len(secretNames) == 0 && len(sshKeys) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(secretNames)+len(sshKeys))
	out = append(out, secretNames...)
	out = append(out, sshKeys...)
	return out, nil
}

func autoLauncherNeed(s client.Settings, agentKind, minLevel string) (api.Need, error) {
	mem, cpus, disk, err := client.EffectivePlaceNeed(s, agentKind, 0, false, 0, false)
	if err != nil {
		return api.Need{}, err
	}
	img := strings.TrimSpace(s.Sandbox.Image)
	if img == "" {
		img = image.DefaultRef + "@" + image.DefaultDigest
	}
	return api.Need{
		Memory:   mem,
		CPUs:     cpus,
		Disk:     disk,
		MinLevel: minLevel,
		Image:    img,
	}, nil
}

func launcherHostFacts(ctx context.Context, h client.Host, c Conn, info *client.HostInfo, sessions []client.Session, rtt, deadline time.Duration) (api.HostFacts, time.Duration, error) {
	if fc, ok := unclean(c).(factsConn); ok && fc.HasFeature(api.FeatureFacts) {
		fctx, cancel := context.WithTimeout(ctx, deadline)
		start := time.Now()
		f, err := fc.Facts(fctx)
		elapsed := time.Since(start)
		cancel()
		if err != nil {
			return api.HostFacts{}, elapsed, err
		}
		if rtt <= 0 {
			rtt = elapsed
		}
		return client.CleanHostFacts(f), rtt, nil
	}
	f := api.HostFacts{
		At:    time.Now().UTC(),
		Level: h.WallFloor,
	}
	if info != nil {
		f.OS = info.OS
		f.Arch = info.Arch
		f.CPUs = info.CPUs
		f.MemTotal = info.MemTotal
		f.MemForSessions = info.MemoryMax
		f.DiskFree = info.DiskFree
	}
	if sp, ok := unclean(c).(capProbeConn); ok && sp.HasFeature("sandbox") {
		pctx, cancel := context.WithTimeout(ctx, deadline)
		p, err := sp.CapProbe(pctx, "")
		cancel()
		if err == nil {
			nowLvl, _ := api.LevelsFor(p, api.RuntimeStatus{})
			f.Level = nowLvl
			if p.MemForSessions > 0 {
				f.MemForSessions = p.MemForSessions
			}
			if p.DiskFree > 0 {
				f.DiskFree = p.DiskFree
			}
		}
	} else if f.Level == "" && info != nil && len(info.Walls) > 0 {
		nowLvl, _ := api.LevelsFor(api.CapProbe{Walls: info.Walls}, api.RuntimeStatus{})
		f.Level = nowLvl
	}
	for _, s := range sessions {
		if s.Alive && !client.Ended(s) && s.SandboxOf == "" && api.IsWalled(s.Wall) {
			f.Sandboxes++
			f.MemReserved += s.MemoryMax
		}
	}
	f.Room = max(f.MemForSessions-f.MemReserved, 0)
	return f, rtt, nil
}

func (m *Model) cancelPlacement(resID string) tea.Cmd {
	if resID == "" {
		return nil
	}
	store := m.eng.Store()
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := store.CancelPlacement(cctx, resID); err != nil {
			client.DebugLog().Warn("cancel placement failed", "id", resID, "err", err)
		}
		return nil
	})
}

func (m *Model) handleAutoStartError(msg startedMsg, waited bool) (bool, tea.Cmd) {
	cancelCmd := m.cancelPlacement(msg.resID)
	if !waited || msg.args.PlacedBy != client.HostAuto || !client.IsRetryablePlacementErr(msg.err) || msg.autoAttempt >= client.MaxAutoPlaceAttempts {
		return false, cancelCmd
	}
	next := msg.startReq
	tried := make(map[string]bool, len(next.autoTried)+1)
	for k, v := range next.autoTried {
		tried[k] = v
	}
	tried[msg.host] = true
	next.autoTried = tried
	next.resID = ""
	next.wallResolved = false
	next.args.Secrets = nil
	next.args.Wall = next.autoWall
	return true, tea.Batch(cancelCmd, m.startAutoSession(next))
}

func (m *Model) onAutoPlaced(msg autoPlacedMsg) tea.Cmd {
	d, _ := m.waiting(msg.req)
	if msg.err != nil {
		cancelCmd := m.cancelPlacement(msg.resID)
		if d != nil {
			d.starting, d.err = false, msg.err
			return cancelCmd
		}
		return tea.Batch(cancelCmd, m.toastErr(msg.err))
	}
	if d == nil {
		return m.cancelPlacement(msg.resID)
	}
	h := m.hostByName(msg.host)
	if h == nil {
		d.starting = false
		d.err = &client.UserError{Msg: "host " + msg.host + " is no longer saved", Hint: "Choose another host and try again.", Code: "host_not_found", Kind: client.KindNotFound}
		return m.cancelPlacement(msg.resID)
	}
	msg.req.resID = msg.resID
	return m.startSession(h, msg.req)
}

func newSessionReason(m *Model) string {
	h, auto := m.newSessionTarget()
	switch {
	case auto:
		return ""
	case h == nil:
		return "choose a host first"
	case h.status == stOffline || h.status == stFailed:
		return h.name() + " is offline"
	}
	return ""
}

func newSessionFormReason(m *Model) string {
	h, auto := m.newSessionTarget()
	if h == nil && !auto {
		return "choose a host first"
	}
	return ""
}
