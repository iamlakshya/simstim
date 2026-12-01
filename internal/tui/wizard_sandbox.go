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
	EnsureSandboxRuntime(ctx context.Context, h client.Host, c Conn, arch string, probe *api.CapProbe) (api.RuntimeStatus, string, error)
	RootApplyCmd(ctx context.Context, h client.Host, script string) (*exec.Cmd, error)
	SaveRootStep(rec client.RootStepRecord) error
	WriteRootScript(hostName, script string) (path, sha string, err error)
	RefreshSSHMaster(ctx context.Context, h client.Host)
}

type sandboxPart struct {
	sandboxAttempted bool
	sandboxVerified  bool
	sandboxBootFail  bool
	sandboxProbe     *api.CapProbe
	sandboxRT        api.RuntimeStatus
	sandboxRTLabel   string
	rootPlan         client.RootStepPlan
	rootConfirm      bool
	rootIn           input
	rootNote         string
	rootPendingSave  *client.RootStepRecord
}

type (
	sandboxProbeMsg struct {
		owner     *wizard
		seq       int
		freshConn Conn
		probe     api.CapProbe
		rtStatus  api.RuntimeStatus
		rtLabel   string
		err       error
		took      time.Duration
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
				Hint: fmt.Sprintf("Update the host helper with %s host add %s.", brand.Name, client.ShellQuote(hostCfg.Name)),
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
	var rtStatus api.RuntimeStatus
	var rtLabel string
	if sb, ok := be.(wizardSandboxBackend); ok {
		rtStatus, rtLabel, err = sb.EnsureSandboxRuntime(ctx, hostCfg, conn, arch, &probe)
		if err != nil {
			dropFresh()
			return sandboxProbeMsg{owner: w, seq: seq, probe: probe, err: err, took: clock().Sub(start)}
		}
	}
	return sandboxProbeMsg{
		owner:     w,
		seq:       seq,
		freshConn: fresh,
		probe:     client.CleanCapProbe(probe),
		rtStatus:  rtStatus,
		rtLabel:   rtLabel,
		took:      clock().Sub(start),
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
	w.rootPlan = client.PlanRootSteps(p, msg.rtStatus)
	w.checks = sandboxProbeChecks(p, w.rootPlan, msg.took)
	if w.rootPlan.UnlocksLevel != "" && len(w.rootPlan.Steps) > 0 {
		return adoptCmd
	}
	return tea.Batch(adoptCmd, w.startSandboxBoot(m))
}

func sandboxProbeChecks(p api.CapProbe, plan client.RootStepPlan, took time.Duration) []check {
	nowLevel, afterRoot := api.LevelsFor(p, api.RuntimeStatus{})
	if nowLevel == "" {
		nowLevel = api.LevelNone
	}
	if plan.UnlocksLevel != "" && (afterRoot == "" || afterRoot == nowLevel) {
		afterRoot = plan.UnlocksLevel
	}
	levelDetail := nowLevel
	if afterRoot != "" && afterRoot != nowLevel {
		levelDetail = fmt.Sprintf("%s now · %s after root step", nowLevel, afterRoot)
	}
	checks := []check{
		{name: "probe", state: ckOK, detail: levelDetail, took: took},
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

func (w *wizard) startSandboxBoot(m *Model) tea.Cmd {
	if w.sandboxProbe == nil {
		return w.startSandboxes(m)
	}
	w.step = wzSandboxes
	w.err = nil
	w.sandboxBootFail = false
	nowLevel, afterRoot := api.LevelsFor(*w.sandboxProbe, api.RuntimeStatus{})
	if nowLevel == "" {
		nowLevel = api.LevelNone
	}
	if afterRoot == "" {
		afterRoot = nowLevel
	}
	if w.rootPlan.UnlocksLevel != "" && afterRoot == nowLevel {
		afterRoot = w.rootPlan.UnlocksLevel
	}
	if nowLevel == api.LevelNone {
		w.sandboxVerified = false
		w.host.WallFloor = api.LevelNone
		w.host.Prepared = w.buildPreparedRecord(nowLevel, afterRoot, api.PrepareResult{}, m.now().UTC())
		return w.saveSandboxHost(m)
	}
	h := m.hostByName(w.host.Name)
	if h == nil || !h.online() {
		w.sandboxBootFail = true
		w.err = w.hostErr(h)
		return nil
	}
	sp, ok := unclean(h.conn).(sandboxPreparer)
	if !ok || !sp.HasFeature(api.FeaturePrepare) {
		w.sandboxVerified = true
		w.host.WallFloor = nowLevel
		w.host.Prepared = w.buildPreparedRecord(nowLevel, afterRoot, api.PrepareResult{}, m.now().UTC())
		return w.saveSandboxHost(m)
	}
	w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckRunning, detail: nowLevel + " wall"})
	ctx, seq := w.beginSandboxOp(m)
	clock := m.now
	return m.bgCmd(func(context.Context) tea.Msg {
		start := clock()
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		res, err := sp.Prepare(cctx, api.PrepareArgs{Level: nowLevel})
		return sandboxBootMsg{
			owner: w,
			seq:   seq,
			level: nowLevel,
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
	if msg.err != nil {
		w.sandboxBootFail = true
		w.sandboxVerified = false
		w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckFailed, detail: msg.level + " wall", took: msg.took})
		w.err = msg.err
		return nil
	}
	bootTook := msg.took
	if msg.res.BootMS > 0 {
		bootTook = time.Duration(msg.res.BootMS) * time.Millisecond
	}
	w.sandboxVerified = true
	w.checks = appendOrUpdateCheck(w.checks, check{name: "test boot", state: ckOK, detail: msg.level + " walls ready", took: bootTook})
	_, afterRoot := api.LevelsFor(*w.sandboxProbe, api.RuntimeStatus{})
	if afterRoot == "" {
		afterRoot = msg.level
	}
	if w.rootPlan.UnlocksLevel != "" && afterRoot == msg.level {
		afterRoot = w.rootPlan.UnlocksLevel
	}
	w.host.WallFloor = msg.level
	w.host.Prepared = w.buildPreparedRecord(msg.level, afterRoot, msg.res, m.now().UTC())
	return w.saveSandboxHost(m)
}

func (w *wizard) buildPreparedRecord(level, afterRoot string, res api.PrepareResult, at time.Time) *client.HostPrepared {
	rt := res.Runtime
	if rt == "" && w.sandboxProbe != nil && len(w.sandboxProbe.Runtimes) > 0 {
		rt = w.sandboxProbe.Runtimes[len(w.sandboxProbe.Runtimes)-1]
	}
	if rt == "" {
		rt = w.sandboxRTLabel
	}
	arch := res.Arch
	if arch == "" && w.sandboxProbe != nil {
		arch = w.sandboxProbe.Arch
	}
	if arch == "" {
		arch = w.plat.Arch
	}
	mem := res.MemTotal
	if mem <= 0 && w.sandboxProbe != nil {
		mem = w.sandboxProbe.MemTotal
	}
	return &client.HostPrepared{
		Level:          level,
		LevelAfterRoot: afterRoot,
		Runtime:        rt,
		Arch:           arch,
		MemTotal:       mem,
		PreparedAt:     at,
	}
}

func (w *wizard) saveSandboxHost(m *Model) tea.Cmd {
	ctx, seq := w.beginSandboxOp(m)
	be, hostCfg := m.be, w.host
	return m.bgCmdFrom(ctx, func(cctx context.Context) tea.Msg {
		if err := cctx.Err(); err != nil {
			return sandboxSavedMsg{owner: w, seq: seq, host: hostCfg, err: err}
		}
		err := be.SaveHost(cctx, hostCfg)
		return sandboxSavedMsg{owner: w, seq: seq, host: hostCfg, err: err}
	})
}

func (w *wizard) onSandboxSaved(m *Model, msg sandboxSavedMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzSandboxes || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.err = msg.err
		return nil
	}
	if h := m.hostByName(w.host.Name); h != nil {
		h.host = msg.host
		m.rowCache.valid = false
	}
	return w.finishSandboxesToReady(m)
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
