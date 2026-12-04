package tui

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// sandboxPreparer is implemented by connections that support sandbox.probe and
// sandbox.prepare (*client.Conn implements it).
type sandboxPreparer interface {
	HasFeature(name string) bool
	CapProbe(ctx context.Context, releaseURL string) (api.CapProbe, error)
	Prepare(ctx context.Context, a api.PrepareArgs) (api.PrepareResult, error)
}

var _ sandboxPreparer = (*client.Conn)(nil)

// wizardSandboxBackend is optionally implemented by Backend (realBackend
// implements it) for runtime delivery, interactive sudo root steps, and writing
// root scripts during the add-host wizard.
type wizardSandboxBackend interface {
	EnsureSandboxRuntime(ctx context.Context, h client.Host, c Conn, arch string, probe *api.CapProbe) (engine.EnsureHostRuntimeResult, error)
	RootApplyCmd(ctx context.Context, h client.Host, script string) (*exec.Cmd, error)
	SaveRootStep(rec client.RootStepRecord) error
	WriteRootScript(hostName, script string) (path, sha string, err error)
	RefreshSSHMaster(ctx context.Context, h client.Host)
}

type sandboxPart struct {
	sandboxAttempted  bool
	sandboxVerified   bool
	sandboxBootFail   bool
	sandboxProbeStale bool
	sandboxProbe      *api.CapProbe
	sandboxRT         api.RuntimeStatus
	sandboxRTLabel    string
	rootPlan          client.RootStepPlan
	rootConfirm       bool
	rootIn            input
	rootNote          string
	rootPendingSave   *client.RootStepRecord
}

type (
	sandboxProbeMsg struct {
		owner           *wizard
		seq             int
		freshConn       Conn
		probe           api.CapProbe
		rtStatus        api.RuntimeStatus
		rtLabel         string
		probeRefreshErr error
		err             error
		took            time.Duration
	}
	sandboxBootMsg struct {
		owner *wizard
		seq   int
		level string
		res   api.PrepareResult
		err   error
		took  time.Duration
	}
	sandboxRootDoneMsg struct {
		owner *wizard
		seq   int
		err   error
	}
	sandboxRootSavedMsg struct {
		owner *wizard
		seq   int
		err   error
	}
	sandboxRootScriptMsg struct {
		owner *wizard
		seq   int
		path  string
		sha   string
		err   error
	}
	sandboxSavedMsg struct {
		owner *wizard
		seq   int
		host  client.Host
		err   error
	}
)

func (w *wizard) beginSandboxOp(m *Model) (context.Context, int) {
	w.stop()
	w.run = true
	ctx, cancel := context.WithCancel(m.backgroundContext())
	w.cancel = cancel
	return ctx, w.seq
}

func (w *wizard) canPrepareSandboxes(conn Conn) bool {
	sp, ok := unclean(conn).(sandboxPreparer)
	return ok && sp.HasFeature("sandbox")
}

func (w *wizard) startSandboxes(m *Model) tea.Cmd {
	return w.startSandboxesMode(m, false)
}

func (w *wizard) startSandboxesMode(m *Model, redial bool) tea.Cmd {
	w.step = wzSandboxes
	w.err = nil
	w.sandboxAttempted = true
	w.sandboxBootFail = false
	w.sandboxProbeStale = false
	w.rootNote = ""
	w.rootConfirm = false
	w.checks = []check{{name: "probe", state: ckRunning, detail: "sandbox drivers"}}
	h := m.hostByName(w.host.Name)
	if h == nil || (!redial && !h.online()) {
		w.checks[0].state = ckFailed
		w.err = w.hostErr(h)
		return nil
	}
	var existingConn Conn
	if h.online() {
		existingConn = h.conn
	}
	if !redial {
		if _, ok := unclean(existingConn).(sandboxPreparer); !ok {
			return w.finishSandboxesToReady(m)
		}
	}
	ctx, seq := w.beginSandboxOp(m)
	be, set, hostCfg, arch, clock := m.be, m.conns, w.host, w.plat.Arch, m.now
	if arch == "" && w.info != nil {
		arch = w.info.Arch
	}
	return m.bgCmd(func(context.Context) tea.Msg {
		start := clock()
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		return runSandboxProbe(cctx, w, seq, be, set, hostCfg, existingConn, arch, redial, start, clock)
	})
}

func runSandboxProbe(ctx context.Context, w *wizard, seq int, be Backend, set *connSet, hostCfg client.Host, existingConn Conn, arch string, redial bool, start time.Time, clock func() time.Time) tea.Msg {
	conn, fresh, err := resolveSandboxProbeConn(ctx, be, set, hostCfg, existingConn, redial)
	if err != nil {
		return sandboxProbeMsg{owner: w, seq: seq, err: err, took: clock().Sub(start)}
	}
	if conn == nil {
		return nil
	}
	dropFresh := func() {
		if fresh != nil {
			set.drop(fresh)
		}
	}
	sp, ok := unclean(conn).(sandboxPreparer)
	if !ok {
		dropFresh()
		return sandboxProbeMsg{
			owner: w,
			seq:   seq,
			err: &client.UserError{
				Msg:  "this host helper does not support sandbox probes",
				Hint: fmt.Sprintf("Update the host helper with %s host upgrade %s.", brand.Name, client.ShellQuote(hostCfg.Name)),
				Code: "unsupported",
				Kind: client.KindFailed,
			},
			took: clock().Sub(start),
		}
	}
	probe, err := sp.CapProbe(ctx, "")
	if err != nil {
		dropFresh()
		return sandboxProbeMsg{owner: w, seq: seq, err: err, took: clock().Sub(start)}
	}
	var rtRes engine.EnsureHostRuntimeResult
	if sb, ok := be.(wizardSandboxBackend); ok {
		rtRes, err = sb.EnsureSandboxRuntime(ctx, hostCfg, conn, arch, &probe)
		if err != nil {
			dropFresh()
			return sandboxProbeMsg{owner: w, seq: seq, probe: probe, err: err, took: clock().Sub(start)}
		}
	}
	return sandboxProbeMsg{
		owner:           w,
		seq:             seq,
		freshConn:       fresh,
		probe:           client.CleanCapProbe(probe),
		rtStatus:        rtRes.Status,
		rtLabel:         rtRes.RuntimeLabel,
		probeRefreshErr: rtRes.ProbeRefreshErr,
		took:            clock().Sub(start),
	}
}

func resolveSandboxProbeConn(ctx context.Context, be Backend, set *connSet, hostCfg client.Host, existingConn Conn, redial bool) (conn, fresh Conn, err error) {
	if !redial {
		return existingConn, nil, nil
	}
	if sb, ok := be.(wizardSandboxBackend); ok {
		sb.RefreshSSHMaster(ctx, hostCfg)
	}
	c, err := dialClean(ctx, be, hostCfg)
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil {
		c.Close()
		return nil, nil, ctx.Err()
	}
	if !set.addUnadopted(c) {
		return nil, nil, nil
	}
	return c, c, nil
}

func (w *wizard) onSandboxProbe(m *Model, msg sandboxProbeMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzSandboxes || !w.run {
		return m.dropConn(msg.freshConn)
	}
	w.run = false
	w.finishOp()
	var adoptCmd tea.Cmd
	if msg.freshConn != nil {
		if h := m.hostByName(w.host.Name); h != nil {
			if cmd, ok := m.adoptConn(h, msg.freshConn, nil, true, false); ok {
				adoptCmd = cmd
			} else {
				adoptCmd = m.dropConn(msg.freshConn)
			}
		} else {
			adoptCmd = m.dropConn(msg.freshConn)
		}
	}
	if msg.err != nil {
		w.checks = []check{{name: "probe", state: ckFailed, detail: "sandbox drivers", took: msg.took}}
		w.err = msg.err
		return adoptCmd
	}
	p := msg.probe
	w.sandboxProbe = &p
	w.sandboxRT = msg.rtStatus
	w.sandboxRTLabel = msg.rtLabel
	w.sandboxProbeStale = msg.probeRefreshErr != nil
	w.rootPlan = client.PlanRootSteps(p, msg.rtStatus)
	w.checks = sandboxProbeChecks(p, w.sandboxRT, w.rootPlan, w.sandboxProbeStale, msg.took)
	if w.rootPlan.UnlocksLevel != "" && len(w.rootPlan.Steps) > 0 {
		return adoptCmd
	}
	return tea.Batch(adoptCmd, w.startSandboxBoot(m))
}

func sandboxProbeChecks(p api.CapProbe, rtStatus api.RuntimeStatus, plan client.RootStepPlan, probeStale bool, took time.Duration) []check {
	nowLevel, afterRoot := engine.ResolveSandboxLevels(p, rtStatus, plan)
	levelDetail := nowLevel
	if afterRoot != "" && afterRoot != nowLevel {
		levelDetail = fmt.Sprintf("%s now · %s after root step", nowLevel, afterRoot)
	}
	checks := []check{
		{name: "probe", state: ckOK, detail: levelDetail, took: took},
	}
	if probeStale {
		checks = append(checks, check{name: "probe refresh", state: ckNote, detail: "stale after runtime install"})
	}
	if p.KVM.Present {
		if p.KVM.Usable {
			checks = append(checks, check{name: "kvm", state: ckOK, detail: "/dev/kvm ready"})
		} else {
			checks = append(checks, check{name: "kvm", state: ckNote, detail: "/dev/kvm present (needs access)"})
		}
	}
	return checks
}

func (w *wizard) sandboxPrepareInput(prepareFeature bool, at time.Time) engine.SandboxPrepareInput {
	var probe api.CapProbe
	if w.sandboxProbe != nil {
		probe = *w.sandboxProbe
	}
	return engine.SandboxPrepareInput{
		Probe:          probe,
		RuntimeStatus:  w.sandboxRT,
		RuntimeLabel:   w.sandboxRTLabel,
		Arch:           w.plat.Arch,
		RootPlan:       w.rootPlan,
		ProbeStale:     w.sandboxProbeStale,
		PrepareFeature: prepareFeature,
		PreparedAt:     at,
	}
}

func (w *wizard) startSandboxBoot(m *Model) tea.Cmd {
	if w.sandboxProbe == nil {
		return w.startSandboxes(m)
	}
	w.step = wzSandboxes
	w.err = nil
	w.sandboxBootFail = false
	initial := engine.DecideSandboxPrepare(w.sandboxPrepareInput(true, m.now().UTC()))
	if !initial.NeedBoot {
		w.sandboxVerified = initial.Verified
		w.host.WallFloor = initial.WallFloor
		w.host.Prepared = initial.Prepared
		return w.saveSandboxHost(m)
	}
	h := m.hostByName(w.host.Name)
	if h == nil || !h.online() {
		w.sandboxBootFail = true
		w.err = w.hostErr(h)
		return nil
	}
	sp, ok := unclean(h.conn).(sandboxPreparer)
	dec := engine.DecideSandboxPrepare(w.sandboxPrepareInput(ok && sp.HasFeature(api.FeaturePrepare), m.now().UTC()))
	if !dec.NeedBoot {
		w.sandboxVerified = dec.Verified
		w.host.WallFloor = dec.WallFloor
		w.host.Prepared = dec.Prepared
		return w.saveSandboxHost(m)
	}
	w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckRunning, detail: dec.Target + " wall"})
	ctx, seq := w.beginSandboxOp(m)
	clock := m.now
	target := dec.Target
	return m.bgCmd(func(context.Context) tea.Msg {
		start := clock()
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		res, err := sp.Prepare(cctx, api.PrepareArgs{Level: target})
		return sandboxBootMsg{
			owner: w,
			seq:   seq,
			level: target,
			res:   client.CleanPrepareResult(res),
			err:   err,
			took:  clock().Sub(start),
		}
	})
}

func (w *wizard) onSandboxBoot(m *Model, msg sandboxBootMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzSandboxes || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	in := w.sandboxPrepareInput(true, m.now().UTC())
	in.RequestedFloor = msg.level
	if msg.err != nil {
		in.BootErr = msg.err
		dec := engine.DecideSandboxPrepare(in)
		w.sandboxBootFail = dec.BootFailed
		w.sandboxVerified = dec.Verified
		w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckFailed, detail: msg.level + " wall", took: msg.took})
		w.err = msg.err
		return nil
	}
	bootTook := msg.took
	if msg.res.BootMS > 0 {
		bootTook = time.Duration(msg.res.BootMS) * time.Millisecond
	}
	in.BootResult = &msg.res
	dec := engine.DecideSandboxPrepare(in)
	w.sandboxVerified = dec.Verified
	w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckOK, detail: msg.level + " walls ready", took: bootTook})
	w.host.WallFloor = dec.WallFloor
	w.host.Prepared = dec.Prepared
	return w.saveSandboxHost(m)
}

func (w *wizard) finishSandboxesToReady(m *Model) tea.Cmd {
	w.step = wzReady
	w.err = nil
	return w.loadAgents(m)
}

func (w *wizard) sandboxesKey(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if w.run {
		return nil
	}
	switch k.String() {
	case "enter":
		if w.err != nil {
			if w.sandboxBootFail {
				return w.startSandboxBoot(m)
			}
			return w.startSandboxes(m)
		}
		if w.rootPlan.UnlocksLevel != "" && len(w.rootPlan.Steps) > 0 {
			w.step = wzRootStep
			w.err = nil
			w.rootConfirm = false
			w.rootNote = ""
			return nil
		}
		return w.finishSandboxesToReady(m)
	case "s":
		if w.err != nil {
			w.sandboxVerified = false
			return w.finishSandboxesToReady(m)
		}
		if w.rootPlan.UnlocksLevel != "" && len(w.rootPlan.Steps) > 0 {
			return w.startSandboxBoot(m)
		}
		return w.finishSandboxesToReady(m)
	}
	return nil
}

// onSandboxProbe routes sandboxProbeMsg to the active wizard or drops its
// unadopted fresh connection when the wizard has already closed.
func (m *Model) onSandboxProbe(msg sandboxProbeMsg) tea.Cmd {
	if w, ok := m.modal.(*wizard); ok {
		return w.onSandboxProbe(m, msg)
	}
	return m.dropConn(msg.freshConn)
}

func appendOrUpdateCheck(checks []check, next check) []check {
	out := append([]check(nil), checks...)
	for i := range out {
		if out[i].name == next.name {
			out[i] = next
			return out
		}
	}
	return append(out, next)
}
