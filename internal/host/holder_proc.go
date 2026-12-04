package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type stopReq struct {
	reason string
	system bool
}

// holderLifecycle owns the holder's stop coordination, status ticker, and
// shadow-terminal PTY writer so shutdown stops and joins every goroutine cleanly.
type holderLifecycle struct {
	stopCh       chan stopReq
	stopOnce     sync.Once
	stopRunOnce  sync.Once
	doneCh       chan struct{}
	tickDone     chan struct{}
	waitDone     chan struct{}
	pgrpEmpty    bool
	ptyEnqueueMu sync.Mutex
	ptyMu        sync.Mutex
	ptyClosed    bool
	ptyQ         ptyWriteQueue
	ptyOutStop   chan struct{}
	ptyOutWG     sync.WaitGroup
}

// lifecycleContext returns a context that cancels when the holder begins
// shutdown (doneCh closes), bounding background work such as CPU profiling.
func (h *Holder) lifecycleContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	if h.life.doneCh == nil {
		return ctx, cancel
	}
	go func() {
		select {
		case <-h.life.doneCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// ptyOutQueue absorbs bursts of shadow-terminal query replies (DA, OSC colors,
// cursor reports) without stalling the VT child reader when the agent reads slowly.
const ptyOutQueue = 256

// HolderTickInterval controls how often Holder.tick refreshes status. Tests may shorten it.
var (
	HolderTickInterval    = time.Second
	holderStopSIGHUPGrace = 3 * time.Second
	holderPgrpSIGHUPGrace = 500 * time.Millisecond
	holderPgrpKillWait    = 1 * time.Second
)

// requestStop initiates holder shutdown once, routing through RunHolder when
// active so RunHolder runs deferred cleanup and returns without os.Exit.
func (h *Holder) requestStop(reason string, system bool) {
	h.life.stopOnce.Do(func() {
		if h.life.stopCh != nil {
			select {
			case h.life.stopCh <- stopReq{reason: reason, system: system}:
			default:
			}
			return
		}
		go h.stop(reason, system)
	})
}

func (h *Holder) queueWatchEvent(ev api.WatchEvent) {
	h.pendingWatch = append(h.pendingWatch, ev)
}

func (h *Holder) takeWatchEvents() []api.WatchEvent {
	if len(h.pendingWatch) == 0 {
		return nil
	}
	evs := h.pendingWatch
	h.pendingWatch = nil
	return evs
}

func recordWatchEvents(evs []api.WatchEvent) {
	for _, ev := range evs {
		RecordWatchEvent(ev)
	}
}

func (h *Holder) abortStartedAgent(ptmx *os.File, cmd *exec.Cmd) {
	h.closeSetupReaders()
	if ptmx != nil {
		_ = ptmx.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

// tick updates the status and saves the manifest when it changed.
func (h *Holder) tick() {
	if h.life.tickDone != nil {
		defer close(h.life.tickDone)
	}
	interval := HolderTickInterval
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-h.life.doneCh:
			return
		case <-t.C:
			last = h.noteTick(last)
			h.step()
		}
	}
}

// stop ends the agent's process group, then the holder. When system is true,
// the session is recorded as stopped with the host, not as ended, so restore
// brings it back after a restart.
func (h *Holder) stop(reason string, system bool) {
	h.life.stopRunOnce.Do(func() {
		if h.life.doneCh != nil {
			close(h.life.doneCh)
		}
		if h.life.tickDone != nil {
			<-h.life.tickDone
		}
		h.mu.Lock()
		exited := h.exited
		h.stopping = system
		h.killed = !system
		h.mu.Unlock()
		h.stopAgentProcess(exited)
		// Always tear down the PTY master before joining readLoop, waitLoop,
		// ptyOut and socket handlers so blocked writes or descendants holding
		// the slave PTY cannot stall shutdown.
		h.closePTY()
		waitChanBounded(h.ptyWriterDone(), holderStopJoinTimeout)
		waitChanBounded(h.readDone, holderStopJoinTimeout)
		waitChanBounded(h.life.waitDone, holderStopJoinTimeout)
		h.closeAlerts()
		if h.vt != nil {
			_ = h.vt.Close()
		}
		if h.life.ptyOutStop != nil {
			close(h.life.ptyOutStop)
			waitGroupBounded(&h.life.ptyOutWG, holderStopJoinTimeout)
		}
		h.waitOOMSnapshots()
		if h.log != nil {
			h.log.Info("holder exiting", "reason", reason)
		}
		h.endAllDebug()
		h.mu.Lock()
		if h.m != nil {
			switch {
			case system:
				h.m.Status.Reason, h.m.Status.Source = reason, "system"
			case !api.StatusEnded(h.m.Status.State, h.m.Status.Source):
				h.m.Status = Status{State: StateExited, Since: time.Now().UTC(), Reason: reason}
			}
		}
		h.mu.Unlock()
		_ = h.save(nil, true)
		h.closeGuestEvents()
		h.closeSockets()
	})
}

func processGroupGone(pid int) bool {
	if pid <= 0 {
		return true
	}
	return errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH)
}

func waitProcessGroupGone(pid int, timeout time.Duration) bool {
	if processGroupGone(pid) {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if processGroupGone(pid) {
			return true
		}
	}
	return processGroupGone(pid)
}

func (h *Holder) markPgrpEmpty() {
	h.mu.Lock()
	h.life.pgrpEmpty = true
	h.mu.Unlock()
}

// noteAgentReaped records whether the agent's process group is already empty
// immediately after cmd.Wait reaps the main agent so later shutdown does not
// signal a recycled PID while still retiring any surviving descendants.
func (h *Holder) noteAgentReaped() {
	if h.cmd != nil && h.cmd.Process != nil && processGroupGone(h.cmd.Process.Pid) {
		h.markPgrpEmpty()
	}
}

func (h *Holder) retireProcessGroup(pid int, sighupSent bool) {
	if pid <= 0 {
		return
	}
	h.mu.Lock()
	alreadyEmpty := h.life.pgrpEmpty
	h.mu.Unlock()
	if alreadyEmpty {
		return
	}
	if processGroupGone(pid) {
		h.markPgrpEmpty()
		return
	}
	if !sighupSent {
		if err := syscall.Kill(-pid, syscall.SIGHUP); errors.Is(err, syscall.ESRCH) {
			h.markPgrpEmpty()
			return
		} else if errors.Is(err, syscall.EPERM) {
			return
		}
	}
	if waitProcessGroupGone(pid, holderPgrpSIGHUPGrace) {
		h.markPgrpEmpty()
		return
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
		h.markPgrpEmpty()
		return
	} else if errors.Is(err, syscall.EPERM) {
		return
	}
	if waitProcessGroupGone(pid, holderPgrpKillWait) {
		h.markPgrpEmpty()
	}
}

func (h *Holder) stopAgentProcess(alreadyExited bool) {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	pid := h.cmd.Process.Pid
	if alreadyExited {
		h.retireProcessGroup(pid, false)
		return
	}
	if h.guest != nil && h.guest.holderUID > 0 {
		// When holder dropped to uid 900 after starting agent as uid 1000,
		// closing the PTY master makes the kernel deliver SIGHUP across UIDs.
		h.closePTY()
	}
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	if h.waitAgentExit(holderStopSIGHUPGrace) {
		// Main agent exited on SIGHUP; still retire any SIGHUP-resistant
		// descendants left in process group -pid.
		h.retireProcessGroup(pid, true)
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = h.waitAgentExit(holderPgrpKillWait)
	if waitProcessGroupGone(pid, holderPgrpKillWait) {
		h.markPgrpEmpty()
	}
}

func (h *Holder) waitAgentExit(timeout time.Duration) bool {
	if h.exitedCh != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-h.exitedCh:
			return true
		case <-timer.C:
			return false
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		exited := h.exited
		h.mu.Unlock()
		if exited {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// ownUnit returns the systemd unit this holder runs in, when it is the unit
// that launchHolder started for session id with systemd-run, or "". Without
// a systemd user manager, a holder stays in the cgroup of whatever started
// it, such as a CI runner's service, and the processes there are not the
// session's.
func ownUnit(id string) string {
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "cgroup"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			if leaf := filepath.Base(rest); leaf == UnitName(id) {
				return leaf
			}
		}
	}
	return ""
}

// cgroupRoot is where the cgroup tree is mounted; tests point it elsewhere.
var cgroupRoot = "/sys/fs/cgroup"

// readOOMKills reads the oom_kill counter of the holder's own unit, the one
// launchHolder started for session id. Without one, it is 0: another
// program's cgroup counts kills that are not the session's.
func readOOMKills(id string) int64 {
	dir := unitCgroupDir(id)
	if dir == "" {
		return 0
	}
	return readKeyed(filepath.Join(dir, "memory.events"))["oom_kill"]
}
