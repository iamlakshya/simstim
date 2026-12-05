package tui

import (
	"context"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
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
	return buildAgentChoices(have, true)
}

type autoPlacedMsg struct {
	req   startReq
	host  string
	resID string
	err   error
}

type placeHostSnap struct {
	host     client.Host
	online   bool
	conn     Conn
	info     *client.HostInfo
	sessions []client.Session
	rtt      time.Duration
}

func fetchLauncherPoolFacts(fctx context.Context, pool []client.Host, byName map[string]placeHostSnap, deadline time.Duration) map[string]client.FactsResult {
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
		go func(ph client.Host, sn placeHostSnap) {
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
}

// startAutoSession picks the best connected host via client.Filter + client.Rank
// (isolation spec 14.10.5) and starts the session on it with placed_by="auto".
func (m *Model) startAutoSession(r startReq) tea.Cmd {
	if err := client.CheckSessionName(r.args.Name); err != nil {
		return func() tea.Msg { return startedMsg{startReq: r, err: err} }
	}
	store := m.eng.Store()
	var s client.Settings
	var warnCmd tea.Cmd
	if _, isReal := m.be.(realBackend); isReal {
		var err error
		s, err = store.LoadSettingsStrict()
		if err != nil {
			return func() tea.Msg { return startedMsg{startReq: r, err: err} }
		}
	} else {
		s, warnCmd = m.refreshSettings()
	}
	if r.autoAttempt == 0 {
		r.autoWall = r.args.Wall
	}

	byName := make(map[string]placeHostSnap, len(m.hosts))
	hosts := make([]client.Host, 0, len(m.hosts))
	for _, hc := range m.hosts {
		hosts = append(hosts, hc.host)
		byName[hc.host.Name] = placeHostSnap{
			host:     hc.host,
			online:   hc.online(),
			conn:     hc.conn,
			info:     hc.info,
			sessions: append([]client.Session(nil), hc.sessions...),
			rtt:      hc.rtt.mid,
		}
	}
	req, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: s,
		WallFlag: r.autoWall,
		Agent:    r.args.Agent,
		Image:    r.args.Image,
		Expose:   r.args.ExposedSecrets,
		SSHKeys:  r.args.SSHKeys,
	})
	if err != nil {
		return tea.Batch(warnCmd, func() tea.Msg { return startedMsg{startReq: r, err: err} })
	}
	req.Exclude = r.autoTried

	return tea.Batch(warnCmd, m.bgCmd(func(ctx context.Context) tea.Msg {
		out, perr := client.Place(client.WithStore(ctx, store), hosts, req, client.PlaceHooks{
			FetchFacts: func(fctx context.Context, pool []client.Host, deadline time.Duration) map[string]client.FactsResult {
				return fetchLauncherPoolFacts(fctx, pool, byName, deadline)
			},
		})
		if perr != nil {
			return autoPlacedMsg{req: r, err: perr}
		}
		chosen := out.Chosen
		baseNeed := req.Need
		r.autoCandidate = &chosen
		r.autoBaseNeed = &baseNeed
		r.args.PlacedBy = client.HostAuto
		r.args.PlaceReason = out.Chosen.Reason
		chosenNeed := out.Chosen.Need
		if chosenNeed.Memory == 0 && chosenNeed.MinLevel == "" {
			chosenNeed = req.Need
		}
		r.args.Need = &chosenNeed
		r.args.Wall = client.ResolveAutoStartWall(out.Chosen, req.Need)
		r.resID = out.ReservationID
		r.autoAttempt++
		return autoPlacedMsg{req: r, host: out.Chosen.Host.Name, resID: out.ReservationID}
	}))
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
	applyCapProbeFallback(ctx, c, info, deadline, &f)
	for _, s := range sessions {
		if s.Alive && !client.Ended(s) && s.SandboxOf == "" && api.IsWalled(s.Wall) {
			f.Sandboxes++
			f.MemReserved += s.MemoryMax
		}
	}
	f.Room = max(f.MemForSessions-f.MemReserved, 0)
	return f, rtt, nil
}

func applyCapProbeFallback(ctx context.Context, c Conn, info *client.HostInfo, deadline time.Duration, f *api.HostFacts) {
	sp, ok := unclean(c).(capProbeConn)
	if !ok || !sp.HasFeature("sandbox") {
		if f.Level == "" && info != nil && len(info.Walls) > 0 {
			f.Level, _ = api.LevelsFor(api.CapProbe{Walls: info.Walls}, api.RuntimeStatus{})
		}
		return
	}
	pctx, cancel := context.WithTimeout(ctx, deadline)
	p, err := sp.CapProbe(pctx, "")
	cancel()
	if err != nil {
		return
	}
	f.Level, _ = api.LevelsFor(p, api.RuntimeStatus{})
	if p.MemForSessions > 0 {
		f.MemForSessions = p.MemForSessions
	}
	if p.DiskFree > 0 {
		f.DiskFree = p.DiskFree
	}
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
	next.autoCandidate = nil
	next.autoBaseNeed = nil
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
	t := m.resolveNewSessionTarget()
	switch {
	case t.err != nil:
		return "could not inspect repository; choose a host"
	case t.pending:
		return "inspecting repository; choose a host"
	case t.auto:
		return ""
	case t.h == nil:
		return "choose a host first"
	case len(t.meta.Candidates) > 1:
		for _, c := range t.meta.Candidates {
			if hc := m.hostByName(c.Name); hc != nil && hc.status != stOffline && hc.status != stFailed {
				return ""
			}
		}
		return t.h.name() + " is offline"
	case t.h.status == stOffline || t.h.status == stFailed:
		return t.h.name() + " is offline"
	}
	return ""
}

func newSessionFormReason(m *Model) string {
	t := m.resolveNewSessionTarget()
	switch {
	case t.err != nil:
		return "could not inspect repository; choose a host"
	case t.pending:
		return "inspecting repository; choose a host"
	case t.h == nil && !t.auto:
		return "choose a host first"
	}
	return ""
}
