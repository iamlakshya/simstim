package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

type stopReq struct {
	reason string
	system bool
}

// holderLifecycle owns the holder's stop coordination, status ticker, and
// shadow-terminal PTY writer so shutdown stops and joins every goroutine cleanly.
type holderLifecycle struct {
	stopCh      chan stopReq
	stopOnce    sync.Once
	stopRunOnce sync.Once
	doneCh      chan struct{}
	tickDone    chan struct{}
	readDone    chan struct{}
	waitDone    chan struct{}
	ptyMu       sync.Mutex
	ptyClosed   bool
	ptyOutStop  chan struct{}
	ptyOutWG    sync.WaitGroup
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
var HolderTickInterval = time.Second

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
		if !exited {
			h.stopAgentProcess()
		}
		// Always tear down the PTY master before joining readLoop, waitLoop,
		// ptyOut and socket handlers so blocked writes or descendants holding
		// the slave PTY cannot stall shutdown.
		h.closePTY()
		waitChanBounded(h.life.readDone, holderStopJoinTimeout)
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

func (h *Holder) stopAgentProcess() {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	pid := h.cmd.Process.Pid
	if h.guest != nil && h.guest.holderUID > 0 {
		// When holder dropped to uid 900 after starting agent as uid 1000,
		// closing the PTY master makes the kernel deliver SIGHUP across UIDs.
		h.closePTY()
	}
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	if h.waitAgentExit(3 * time.Second) {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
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

// errEnding is the error of a rename while the holder makes its last save.
var errEnding = errors.New("the session is ending")

// rename saves the new session name under op.lock and saveMu before
// updating h.m.Name in memory, so a delete confirmed under the old name
// always sees the saved rename (cli-spec 9.5).
func (h *Holder) rename(name string) error {
	unlock, err := lockSessionWait(h.id, renameWait)
	if err != nil {
		return err
	}
	defer unlock()
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	if h.closed {
		return errEnding
	}
	h.mu.Lock()
	cp := *h.m
	h.mu.Unlock()
	cp.Name = name
	if err := cp.Save(); err != nil {
		return err
	}
	h.mu.Lock()
	h.m.Name = name
	h.mu.Unlock()
	return nil
}

// save writes the current manifest unless the holder has made its last save.
// After that, Delete may remove the session's folder at any moment, and a late
// save would bring it back. Capturing h.m inside saveMu preserves monotonic
// state order so a delayed tick snapshot can never overwrite an exited state or
// a saved rename.
func (h *Holder) save(m *Manifest, last bool) error {
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	if h.closed {
		return nil
	}
	h.mu.Lock()
	var cp Manifest
	switch {
	case h.m != nil:
		cp = *h.m
	case m != nil:
		cp = *m
	default:
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()
	h.closed = last
	if h.isGuest() {
		// Never write the environment (which may include exposed secrets) to
		// the guest manifest file (decision 0032).
		cp.Env = nil
		return cp.SaveTo(h.guest.manifestPath)
	}
	return cp.Save()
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

func envValue(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok {
			return v
		}
	}
	return ""
}

// lookPath finds name in the given PATH value.
func lookPath(name, path string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, name)
		//nolint:gosec // G703: dir is a PATH entry and name contains no path separator
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed on this host (not found on PATH)", name)
}

// SessionImageLabel returns the human-readable image name recorded on m, or
// empty when m does not name an image.
func SessionImageLabel(m *Manifest) string {
	if m == nil {
		return ""
	}
	var refs []string
	if m.Image != nil {
		refs = append(refs, m.Image.Ref, m.Image.PlatformDigest, m.Image.Digest)
	}
	if m.Wall != nil {
		refs = append(refs, m.Wall.ImageRef)
	}
	return imageRefLabel(refs...)
}

func imageRefLabel(refs ...string) string {
	for _, r := range refs {
		if s := strings.TrimSpace(r); s != "" {
			return s
		}
	}
	return ""
}

func hasSessionImageWall(m *Manifest) bool {
	if !isWalled(m) {
		return false
	}
	switch m.Wall.Level {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	}
	return m.Image != nil
}

func programNotFoundInImageMessage(name, imageRef, detail string) string {
	var msg string
	if img := api.CleanText(strings.TrimSpace(imageRef), 200); img != "" {
		msg = name + " is not in the session's image " + img
	} else {
		msg = name + " is not in the session's image"
	}
	if detail != "" {
		msg += " (" + detail + ")"
	}
	return msg
}

func lookPathForSession(m *Manifest, name, path string) (string, error) {
	bin, err := lookPath(name, path)
	if err == nil {
		return bin, nil
	}
	if hasSessionImageWall(m) {
		return "", errors.New(programNotFoundInImageMessage(name, SessionImageLabel(m), "not found on PATH"))
	}
	return "", err
}

func formatStartExecError(m *Manifest, arg0 string, err error) error {
	if hasSessionImageWall(m) && errors.Is(err, os.ErrNotExist) &&
		!strings.HasPrefix(arg0, "/work/") && !strings.HasPrefix(arg0, "./") {
		return errors.New(programNotFoundInImageMessage(arg0, SessionImageLabel(m), "no such file or directory"))
	}
	return fmt.Errorf("start %s in a terminal: %w", arg0, err)
}

// snapshotLines is how much scrollback a new client gets in a snapshot.
const snapshotLines = 5000

// startVT starts the shadow terminal that sits next to this binary. Without it
// the holder still works: new clients get the raw ring instead of a snapshot.
func (h *Holder) startVT() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(exe), brand.VTBinary)
	if _, err := os.Stat(path); err != nil {
		alt := filepath.Join(filepath.Dir(exe), "bin", brand.VTBinary)
		if _, err2 := os.Stat(alt); err2 == nil {
			path = alt
		} else {
			h.log.Info("no shadow terminal, new clients get the raw output", "path", path)
			return
		}
	}
	h.startVTWith(path)
}

func (h *Holder) startVTWith(path string) {
	ptyOut := make(chan []byte, ptyOutQueue)
	ptyOutStop := make(chan struct{})
	h.mu.Lock()
	cols, rows := h.m.Term.Cols, h.m.Term.Rows
	tp, tpv := envValue(h.m.Env, "TERM_PROGRAM"), envValue(h.m.Env, "TERM_PROGRAM_VERSION")
	h.mu.Unlock()
	vt, err := StartVT(VTOptions{
		Path: path, Cols: cols, Rows: rows,
		History: func() ([]byte, int64) {
			h.mu.Lock()
			defer h.mu.Unlock()
			d, _ := h.ring.ReadFrom(h.ring.Start())
			return d, h.ring.Start()
		},
		OnWrite: func(p []byte) {
			select {
			case <-ptyOutStop:
			default:
				select {
				case ptyOut <- append([]byte(nil), p...):
				case <-ptyOutStop:
				default: // the agent is not reading its input; drop the reply
				}
			}
		},
		Log: h.log,
	})
	if err != nil {
		close(ptyOutStop)
		h.log.Warn("shadow terminal did not start", "err", err)
		return
	}
	h.ptyOut = ptyOut
	h.life.ptyOutStop = ptyOutStop
	h.life.ptyOutWG.Add(1)
	go func() {
		defer h.life.ptyOutWG.Done()
		for {
			select {
			case <-ptyOutStop:
				return
			case b := <-ptyOut:
				_, _ = h.writePTY(b)
			}
		}
	}()
	if tp != "" {
		if err := vt.SetProfile(VTProfile{XTVersion: strings.TrimSpace(tp + " " + tpv)}); err != nil {
			h.log.Warn("shadow terminal profile was refused", "err", err)
		}
	}
	vt.AnswerQueries(true) // no client yet
	h.mu.Lock()
	h.vt = vt
	h.mu.Unlock()
}
