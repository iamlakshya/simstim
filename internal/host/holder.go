package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/pty"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/version"
)

// RingSize is how much raw output each session keeps for replay.
const RingSize = 8 << 20

// Holder owns one session: its PTY, output ring, socket and manifest.
type Holder struct {
	id   string
	log  *slog.Logger
	ln   net.Listener
	ptmx *os.File
	cmd  *exec.Cmd
	// hookLn is the hook socket's listener. peerCheck is true when the
	// holder checks where each peer runs (holder_peer.go).
	hookLn    net.Listener
	peerCheck bool

	mu           sync.Mutex
	m            *Manifest
	ring         *ring.Ring
	clients      map[*hclient]struct{}
	leader       *hclient
	everAttached bool
	scan         scanner
	osc7501      oscStatus
	osc133       oscStatus
	lastOut      time.Time
	needInput    bool
	busy         bool
	exited       bool
	exitedCh     chan struct{}
	ended        proto.Ended
	dirty        bool
	// The memory cap's kills (holder_oom.go): the count accounted for, the
	// count the last tick read, and whether cmd.Wait has returned.
	oomSeen  int64
	oomNoted int64
	reaped   bool
	// The warning before the memory cap (holder_mem.go).
	mem memWatch
	// Live memory and CPU sampler owned by tick() (resource.go).
	res ResourceSampler
	// oomSnapped is the kill count of the last snapshot of the unit's
	// processes (holder_oomsnap.go).
	oomSnapped int64
	// stopping is true during host shutdown; killed is true during a kill/delete request.
	stopping, killed bool
	// saveMu orders the manifest's saves; closed is set by the last one.
	saveMu sync.Mutex
	closed bool
	// From agent hooks.
	hookSeen    bool
	hookBusy    bool
	lastTurnEnd time.Time
	notifyMsg   string
	// readDone is closed when readLoop has read all the agent's output.
	readDone chan struct{}
	// The shadow terminal, for snapshots and query answers; nil if unavailable.
	vt     *VT
	ptyOut chan []byte // ordered writes to the PTY from the shadow terminal
	// From screen rules.
	scr       *screenModel
	ruleState string
	ruleID    string
	// Alerts to the user's own destinations (alerts.go).
	al holderAlerts
	// Before the agent starts: its secrets (secrets.go), and notes to show in
	// its terminal first (start.go).
	secretEnv []string
	notes     []string
	// The debug trace (holder_trace.go), on while a traced client is attached.
	dbg holderDebug
	// guest is non-nil when the holder runs inside a wall under guest init.
	guest *guestConfig
	setup holderSetup
	// Tracked socket connections, OOM snapshot tasks, lifecycle, and deferred watch events.
	conns        holderConns
	oomTasks     holderOOMTasks
	life         holderLifecycle
	pendingWatch []api.WatchEvent
}

// RunHolder runs the holder for session id until the session is killed.
func RunHolder(id string) error {
	g, m, err := loadHolderManifest(id)
	if err != nil {
		return err
	}
	lf, err := openHolderLog(holderLogPath(id, g), holderLogMax)
	if err != nil {
		return err
	}
	defer lf.Close()
	chownFileForHolder(holderLogPath(id, g), g)
	lines := diag.NewLines()
	h := &Holder{
		id:       id,
		m:        m,
		log:      newHolderLog(lf, lines),
		ring:     ring.New(RingSize),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		guest:    g,
		life: holderLifecycle{
			stopCh: make(chan stopReq, 1),
			doneCh: make(chan struct{}),
		},
	}
	h.dbg.lines = lines
	// A holder that starts again, as after a reboot, starts with debug off.
	m.DebugUntil = nil
	h.log.Info("holder starting", "session", id, "helper", brand.HostBinary, "version", version.Version, "guest", g != nil)
	if g != nil && g.eventsNonblockErr != nil {
		h.log.Warn("guest events pipe stayed blocking", "err", g.eventsNonblockErr)
	}
	restored := wasRestored(m)
	if err := h.listen(); err != nil {
		h.log.Error("listen failed", "err", err)
		h.emitGuestStart(err)
		h.closeGuestEvents()
		return err
	}
	h.secretsBeforeStart(restored)
	// Register host-shutdown signals before starting the agent or publishing
	// readiness so an early SIGTERM cannot hit SIG_DFL and orphan the agent.
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sig)
	if err := h.start(); err != nil {
		h.log.Error("agent did not start", "err", err)
		h.emitGuestStart(err)
		h.mu.Lock()
		code := 127
		reason := strings.TrimSpace(err.Error())
		if reason == "" {
			reason = "the agent did not start"
		}
		h.m.Status = Status{State: StateErrored, Since: time.Now().UTC(), ExitCode: &code, Reason: reason}
		h.mu.Unlock()
		_ = h.save(nil, true)
		h.closeGuestEvents()
		h.closeSockets()
		return err
	}
	h.startAlerts(restored)
	h.startVT()
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)
	h.emitGuestStart(nil)
	h.startSetupWatch()
	h.life.waitDone = make(chan struct{})
	go h.readLoop()
	go h.waitLoop()
	h.life.tickDone = make(chan struct{})
	go h.tick()

	select {
	case s := <-sig:
		h.log.Info("stopping on a signal", "signal", s.String())
		// A signal means the system (or the user's manager) is stopping the
		// session, for example at shutdown. The agent did not end by itself,
		// so the session stays eligible for restore after the restart.
		h.stop("stopped with the host", true)
	case req := <-h.life.stopCh:
		h.stop(req.reason, req.system)
	}
	return nil
}

func (h *Holder) start() error {
	m := h.m
	launchArgv := m.Agent.EffectiveLaunchArgv()
	if len(launchArgv) == 0 {
		return errors.New("no command to run")
	}
	// The setup (or resume) hook and any notes show in the session's
	// terminal before the agent (start.go). After a restore or a resume, the
	// hook is the resume hook.
	argv, statusW, outW := h.prepareStartCommand(m)
	bin, err := lookPathForSession(m, argv[0], envValue(m.Env, "PATH"))
	if err != nil {
		h.abortSetupPipes(statusW, outW)
		return err
	}
	cmd := exec.CommandContext(context.Background(), bin, argv[1:]...)
	cmd.Args[0] = argv[0]
	attachSetupPipes(cmd, statusW, outW)
	// Secrets go into the agent's environment (and transiently into setup log redaction).
	cmd.Env = append(append([]string(nil), m.Env...), h.secretEnv...)
	cmd.Dir = m.Cwd
	cols, rows := h.startSize()
	ptmx, startedCmd, err := startAgentPTY(cmd, &pty.Winsize{Cols: clampCols(cols), Rows: clampRows(rows)}, h.guest)
	closeFile(statusW)
	closeFile(outW)
	h.captureSetupSecrets()
	cmd.Env, h.secretEnv = nil, nil
	if err != nil {
		h.closeSetupReaders()
		return formatStartExecError(m, argv[0], err)
	}
	cmd = startedCmd
	cmd.Env = nil
	if err := placeGuestAgentInCgroup(cmd.Process.Pid, h.guest); err != nil {
		h.abortStartedAgent(ptmx, cmd)
		return fmt.Errorf("place guest agent in cgroup: %w", err)
	}
	if err := dropHolderPrivileges(h.guest); err != nil {
		h.abortStartedAgent(ptmx, cmd)
		return fmt.Errorf("drop holder privileges: %w", err)
	}
	h.ptmx = promotePTYMaster(ptmx)
	if _, ok := agents.Find(m.Agent.Kind); ok {
		h.scr = newScreenModel(cols, rows)
	}
	h.cmd = cmd
	if cmd.Process != nil {
		h.life.proc.SetPID(cmd.Process.Pid)
	}
	if !h.isGuest() {
		// Make the agent, not the holder, the first choice of the OOM killer.
		_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("500"), 0)
		h.oomSeen = readOOMKills(h.id)
		h.oomNoted, h.oomSnapped = h.oomSeen, h.oomSeen
		h.startMemory()
	}

	h.mu.Lock()
	now := time.Now().UTC()
	if !h.isGuest() {
		if u := ownUnit(h.id); u != "" {
			m.Run.Unit = u
		}
	}
	m.Run.HolderPID = os.Getpid()
	m.Run.AgentPID = cmd.Process.Pid
	m.Run.Socket = h.socketPath()
	m.Run.BootID = BootID()
	m.Run.StartedAt = now
	if exe, err := os.Executable(); err == nil {
		m.HolderBinary = exe
	}
	m.HostVersion = version.Version
	m.Status = Status{State: StateWorking, Since: now, Source: "start"}
	h.lastOut = time.Now()
	mCopy := *m
	h.mu.Unlock()
	if err := h.save(&mCopy, false); err != nil {
		h.log.Warn("manifest not saved", "err", err)
	}
	// The program and the count of its arguments only: an argument can hold
	// a prompt's text or a key, and the log goes into a debug bundle.
	h.log.Info("agent started", "program", launchArgv[0], "args", len(launchArgv)-1, "pid", cmd.Process.Pid)
	return nil
}

func (h *Holder) output(data []byte) {
	lt := h.lockTimed()
	off := h.ring.End()
	h.ring.Write(data)
	if h.vt != nil {
		h.vt.Feed(off, data)
	}
	payload := proto.EncodeOutput(off, data)
	for c := range h.clients {
		if !c.attached {
			continue
		}
		select {
		case c.out <- outFrame{proto.TOutput, payload}:
		default:
			h.log.Warn("client too slow, dropping it")
			c.attached = false
			delete(h.clients, c)
			if h.leader == c {
				h.leader = nil
			}
			if h.vt != nil && !h.anyAttached() {
				h.vt.AnswerQueries(true)
			}
			go c.close()
		}
	}
	h.lastOut = time.Now()
	h.m.LastActivityAt = time.Now().UTC()
	fed := lt.now()
	h.scr.feed(data)
	feed := lt.since(fed)
	h.scan.feed(data, h.applyScanSignal)
	h.dirty = true
	h.mu.Unlock()
	lt.read(len(data), feed)
	h.guestActivity()
}

func (h *Holder) waitLoop() {
	defer func() {
		if h.life.waitDone != nil {
			close(h.life.waitDone)
		}
	}()
	err := h.life.proc.Reap(h.cmd)
	newKills, snap := h.reap()
	if snap > 0 {
		h.goSnapshot(snap)
	}
	// The agent's last output may still be in the PTY. Let the reader take
	// it first, so that clients see it before they hear of the end. A
	// process the agent left behind can keep the PTY open: wait a moment only.
	drainWait := time.Second
	h.mu.Lock()
	if h.stopping || h.killed {
		drainWait = 100 * time.Millisecond
	}
	h.mu.Unlock()
	select {
	case <-h.readDone:
	case <-time.After(drainWait):
	}
	h.waitSetupWatch()
	ended, killed := endOf(err)
	// New kills and a SIGKILL: the cap stopped the agent. New kills without
	// one: it stopped other processes, which no tick has claimed yet.
	ended.OOM = killed && newKills
	childOOM := newKills && !killed
	h.log.Info("agent exited", "code", ended.ExitCode, "signal", ended.Signal, "oom", ended.OOM, "child_oom", childOOM)
	h.mu.Lock()
	if !h.exited {
		h.exited = true
		if h.exitedCh != nil {
			close(h.exitedCh)
		}
	}
	h.ended = ended
	if h.stopping {
		// The holder stopped the agent because the system is stopping: keep
		// the session's state, so it is restored after the restart.
		h.mu.Unlock()
		return
	}
	code := ended.ExitCode
	st := Status{State: StateExited, Since: time.Now().UTC(), ExitCode: &code, Signal: ended.Signal, OOM: ended.OOM, Source: "process"}
	if ended.OOM {
		st.State = StateErrored
		st.Reason = "oom"
	} else if code != 0 {
		st.State = StateErrored
	}
	if childOOM {
		// Not the OOM flag: on an ended session, it means the cap stopped
		// the agent itself.
		st.Reason = oomChildReason
		if !h.killed {
			h.alertOOM()
		}
	}
	h.m.Status = st
	if !h.killed {
		h.alertEnded(ended)
	}
	b, _ := json.Marshal(ended)
	attached := 0
	for c := range h.clients {
		if c.attached {
			attached++
			select {
			case c.out <- outFrame{proto.TEnded, b}:
			default:
			}
		}
	}
	// Save a copy: other goroutines change the manifest under the lock.
	everAttached, wasKilled := h.everAttached, h.killed
	watchEvs := h.takeWatchEvents()
	m := *h.m
	h.mu.Unlock()
	recordWatchEvents(watchEvs)
	h.emitGuestEnded(ended)
	_ = h.save(&m, false)
	h.recordHolderEndedEvent(m, wasKilled, &code, ended.Signal, ended.OOM)
	if !h.isGuest() && m.RemoveOnExit && attached == 0 && (!m.RemoveWaitAttach || everAttached) {
		h.finishDetachedOnExit()
	}
}

// step is one tick: it reads the unit's memory files, updates the status,
// and saves the manifest when it changed.
func (h *Holder) step() {
	mem := h.readMem()
	lt := h.lockTimed()
	on := h.mem.on
	h.checkMemory(mem)
	h.snapshotBefore(on)
	// Before updateStatus: a kill that it claims clears the memory warning's
	// mark, and the status shows that in the same tick.
	if kills := h.checkOOM(mem.kills); kills > 0 {
		h.goSnapshot(kills) // in a goroutine: it reads no file under the lock
	}
	if !h.exited && !h.stopping && !h.killed {
		h.updateStatus()
	}
	dirty := h.dirty
	h.dirty = false
	reaped := h.reaped
	watchEvs := h.takeWatchEvents()
	var snapshot Manifest
	if dirty {
		snapshot = *h.m
	}
	h.mu.Unlock()
	lt.tick()
	recordWatchEvents(watchEvs)
	if !reaped && !h.isGuest() && h.mem.dir != "" && h.id != "" {
		h.res.Record(h.id, h.mem.dir, mem.current, time.Now())
	}
	if dirty {
		if err := h.save(&snapshot, false); err != nil {
			h.log.Warn("manifest not saved", "err", err)
		}
	}
}

// updateStatus sets the session's state from the screen rules, the agent's
// hooks and notifications, the memory warning, and its output. The caller
// holds h.mu.
func (h *Holder) updateStatus() {
	if h.scr != nil && h.scr.dirty {
		h.scr.dirty = false
		h.ruleState, h.ruleID, _ = agents.Detect(h.m.Agent.Kind, h.scr.screen())
		if full := h.scr.altScreen(); full != h.m.Status.FullScreen {
			h.m.Status.FullScreen = full
			h.dirty = true
		}
	}
	state, src, reason := h.agentState()
	agentPrev := h.al.agent
	h.al.agent = state
	if h.mem.mark && state != StateNeedsInput {
		// Close to the memory cap (holder_mem.go), after the agent's own wait.
		state, src, reason = StateNeedsInput, srcMemory, h.mem.reason()
	}
	// The wait can also pass between the agent and the memory warning.
	handover := state == StateNeedsInput && (src == srcMemory) != (h.m.Status.Source == srcMemory)
	nextReason := statusReason(state, src, reason, h.m.Status.OOM)
	if state != h.m.Status.State || handover {
		prevState := h.m.Status.State
		oom := h.m.Status.OOM
		h.m.Status = Status{
			State:      state,
			Since:      time.Now().UTC(),
			Source:     src,
			Reason:     nextReason,
			FullScreen: h.m.Status.FullScreen,
			OOM:        oom,
		}
		if src == srcMemory {
			h.mem.shown = time.Now()
		}
		h.dirty = true
		h.recordHolderStateEvent(prevState, state, h.m.Status.Reason)
	} else if (api.IsStatusSequenceSource(src) || api.IsStatusSequenceSource(h.m.Status.Source) ||
		src == "hook" || h.m.Status.Source == "hook" || nextReason != h.m.Status.Reason) &&
		(src != h.m.Status.Source || nextReason != h.m.Status.Reason) {
		h.m.Status.Source = src
		h.m.Status.Reason = nextReason
		h.dirty = true
	}
	h.emitGuestStatus()
	if h.al.agent != agentPrev {
		// Alerts follow the agent's own state, so its turns and questions
		// count while the memory warning shows too.
		h.alertState(agentPrev, h.al.agent)
	}
}
