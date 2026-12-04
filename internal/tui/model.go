package tui

import (
	"context"
	"errors"
	"sort"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	uv "github.com/charmbracelet/ultraviolet"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// screen is the one list the launcher shows (docs/contributing/ux-spec.md 2): the hosts, or
// the sessions on one host.
type screen int

const (
	scrHosts screen = iota
	scrSessions
)

// sessKey names a session across hosts.
type sessKey struct{ host, id string }

// Options configure the launcher.
type Options struct {
	// Motion turns animation on. See motionOn.
	Motion bool
	// NoColor disables ANSI colour for this launcher run without mutating NO_COLOR.
	NoColor bool
	// Now is the clock. Tests set it.
	Now func() time.Time
	// Switcher opens on the sessions of every host, for a quick switch.
	Switcher bool
	// Local is the guided setup's view of this computer. The command tree
	// passes one that knows its providers.
	Local onboard.Local
	// Engine is the shared core from the composition root (0066); nil uses a default.
	Engine *engine.Engine
	deps   *launcherDeps
}

// Model is the launcher: one list at a time, and the dialogs drawn over it.
type Model struct {
	scope           runScope
	be              Backend
	eng             *engine.Engine
	settings        client.Settings
	commands        []*command
	settingsSeq     uint64
	settingsApplied uint64
	configWarn      string
	configInvalid   bool
	now             func() time.Time
	motion, noColor bool

	width, height int
	dark          bool
	richColor     bool // 256 colours or more: the brand gradient shows
	truecolor     bool
	colors        termColors // the terminal's own colours, for smooth blends
	focused       bool       // the terminal window has focus

	hosts    []*hostConn
	loadErr  error
	mem      memory   // what the last run saw (memory.go)
	sshHosts []string // the Host aliases in the user's SSH config

	screen     screen
	cur        string // the host the sessions screen shows; "" for every host
	hostSel    int    // index into visibleHosts()
	hostTop    int
	sel        sessKey
	want       sessKey // a session to select as soon as it is listed
	selIdx     int
	autoSel    bool // the selection was not picked by the user, so it stays on top
	sessTop    int
	hideExited bool
	prompt     *promptState // the search or quick-start line, when open

	preview previewState

	rename    *renameState
	modal     modal
	policySeq uint64
	editorOp  uint64
	toasts    toastStack
	quitArmed bool

	// Motion: when it all began, when the list last appeared, when the
	// dialog on top opened; ticking is true while a frame tick is pending.
	epoch    time.Time
	revealAt time.Time
	modalAt  time.Time
	quitAt   time.Time
	slideAt  time.Time
	slideDir int // +1 into a host's sessions, -1 back to the hosts
	selAt    time.Time
	selFrom  int // the row the selection left, for its glide
	jacking  *jackIn
	ticking  bool

	// logoClock is how far the logo's wave has run. Only a frame tick moves
	// it, so the logo stays still while nothing else moves.
	logoClock time.Duration

	traces      map[sessKey][]time.Time         // moments of output, for each row's trace
	traceIdx    traceIndex                      // latest trace timestamps per host and overall (signal.go)
	hostTraces  map[string][]time.Time          // merged per-host traces, updated on session lists
	hostCounts  map[*hostConn]hostSessionCounts // cached per-host needs-input/animating counts
	activity    map[sessKey]activity            // what each session is doing, from its screen
	activityAt  time.Time                       // when an activity line last changed
	rowCache    rowsCache                       // cached ordered sessions list and row badges
	searchCache searchCache                     // cached cross-host search results and row badges
	geo         boxGeo                          // where the launcher's box was last drawn
	modalGeo    boxGeo                          // and the dialog on top

	// attach is kept for the whole run, so attaching to the same session
	// again continues from the byte the terminal already shows.
	attach        *client.AttachState
	defaultHost   string
	repoOrigin    string
	savedImages   client.SavedImageIndex
	lastAgent     map[string]string
	unpinnedNoted map[string]bool  // hosts whose "no wall floor yet" notice already showed (spec 8.4)
	resuming      map[sessKey]bool // the sessions whose resume runs (resume.go)
	conns         *connSet
	dbg           launcherDebug // what the debug commands turned on (debug.go)

	// exec hands the terminal to a blocking command; after delivers msg
	// after d. Tests replace both.
	exec          func(tea.ExecCommand, tea.ExecCallback) tea.Cmd
	after         func(d time.Duration, msg tea.Msg) tea.Cmd
	handoff       bool
	pendingAttach *pendingAttach
	pendingExec   *pendingExec
	stopInput     func() bool
	inputErr      error
	waiters       atomic.Int32
	hostSaves     hostSaveCompletions
}

// renameState is the inline rename of a session row.
type renameState struct {
	key  sessKey
	old  string // the name as the host sent it; the field shows it cleaned
	in   input
	busy bool
	// edited is true once a key changed the field. Until then, Enter keeps
	// the host's name, hidden characters and all.
	edited bool
}

// New builds the launcher. It reads the saved hosts at once; everything
// that touches the network runs later, in commands.
func New(ctx context.Context, be Backend, o Options) *Model {
	m := &Model{
		scope: newRunScope(ctx), be: be, now: o.Now, motion: o.Motion, noColor: o.NoColor,
		width: 80, height: 24, dark: true, focused: true,
		autoSel:       true,
		attach:        &client.AttachState{},
		lastAgent:     map[string]string{},
		unpinnedNoted: map[string]bool{},
		traces:        map[sessKey][]time.Time{},
		hostTraces:    map[string][]time.Time{},
		activity:      map[sessKey]activity{},
		conns:         newConnSet(),
		exec:          tea.Exec,
		after: func(d time.Duration, msg tea.Msg) tea.Cmd {
			return tea.Tick(d, func(time.Time) tea.Msg { return msg })
		},
	}
	if m.now == nil {
		m.now = time.Now
	}
	m.eng = o.Engine
	if m.eng == nil {
		m.eng = engine.New(engine.Deps{Clock: m.now})
	}
	m.epoch, m.revealAt = m.now(), m.now()
	m.settings, m.configWarn = readBackendSettings(be)
	if m.configWarn != "" {
		m.configInvalid = true
	} else {
		m.configWarn = oldKeymapWarning(m.settings.Keymap)
	}
	m.commands = withKeymap(registry(), m.settings.Keymap)
	hosts, err := be.LoadHosts(ctx)
	m.loadErr = err
	m.defaultHost = be.DefaultHost()
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	for _, h := range hosts {
		m.hosts = append(m.hosts, &hostConn{host: h})
	}
	m.restore(o.Switcher)
	if d, ok := be.(interface {
		demoTraces(time.Time) map[sessKey][]time.Time
	}); ok {
		m.seedTraces(d.demoTraces(m.now()))
	}
	switch {
	case o.Switcher && len(m.hosts) > 0:
		m.screen, m.cur = scrSessions, ""
	case m.want != (sessKey{}):
		// Where the last run left off.
	case len(m.hosts) == 1:
		// One host: its sessions are the only useful list.
		m.screen, m.cur = scrSessions, m.hosts[0].name()
	}
	m.openBg(ctx)
	m.syncSel()
	return m
}

// Close closes every connection and saves what the launcher saw. Run calls
// it after the program ends.
func (m *Model) Close() {
	m.cancelPreview()
	m.pauseBg()
	_ = m.drainHostSaves(true)
	if w, ok := m.modal.(*wizard); ok {
		w.stop()
		w.conn = nil
	}
	if g, ok := m.modal.(*guide); ok {
		m.stopGuide(g) // join cleanup and retain completed saved hosts
	}
	m.stopBundle() // a bundle that stops leaves no file
	m.remember()()
	m.conns.closeAll()
}

// Init starts the connections and the timers.
func (m *Model) Init() tea.Cmd {
	cmds := []tea.Cmd{
		m.loadSSHHosts(),
		m.loadRepoOrigin(),
		m.loadSavedImages(),
		tea.RequestBackgroundColor,
		tea.RequestForegroundColor,
		queryPalette(),
		m.after(refreshEvery, refreshTickMsg{}),
		m.after(latencyEvery, latencyTickMsg{}),
		m.after(factsEvery, factsTickMsg{}),
		m.after(activityEvery, activityTickMsg{}),
		m.debugOnStart(),
	}
	for _, h := range m.hosts {
		cmds = append(cmds, m.dial(h))
	}
	if m.loadErr != nil {
		msg, hint := errText(m.loadErr)
		m.toasts.push(m.now(), toastError, sentence(msg), hint)
		cmds = append(cmds, m.after(toastErrorLife, toastTickMsg{}))
	}
	if m.configWarn != "" {
		m.toasts.push(m.now(), toastWarning, sentence(m.configWarn), brand.Name+" config check")
		cmds = append(cmds, m.after(toastErrorLife, toastTickMsg{}))
	}
	return tea.Batch(append(cmds, m.startTimers())...)
}

// Timer and result messages.
type (
	previewTickMsg struct{ seq int }
	opDoneMsg      struct {
		host       string
		ok         string
		err        error
		drop       string // a session to take off the list
		removeHost bool   // remove host from the launcher (destroyed per-session machine)
		// warn, when set, replaces ok: the operation worked, with a
		// problem that hint says how to fix.
		warn, hint string
		hookFails  []client.HookFailure
	}
	foldersMsg struct {
		host, prefix string
		res          client.FoldersResult
		quick        bool // for the quick-start line
	}
	activityTickMsg struct{}
	startedMsg      struct {
		startReq        // what started: a question about it sends it again
		s               *client.Session
		err             error
		warn            *client.UserError // the answers about setup scripts did not parse
		grantWarn       *client.UserError // the answers about repository grants did not parse
		wallNotice      string            // unpinned host or raised-config notice
		unpinnedHost    string            // host name when wallNotice is an unpinned notice
		downgradePrompt *downgradeInfo    // non-nil when confirmation is required to downgrade
		hookFails       []client.HookFailure
	}
	attachDoneMsg struct {
		host, id, name string
		res            client.AttachResult
		err            error
	}
	settingsMsg struct {
		s    client.Settings
		warn string
		seq  uint64
	}
	sshHostsMsg struct{ hosts []string }
)

// Update handles one message. It never blocks: everything slow is a command.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	before, modal, scr, cur, armed := m.sel, m.modal, m.screen, m.cur, m.quitArmed
	selIdx, hostSel := m.selIdx, m.hostSel
	cmd := m.update(msg)
	if _, wasPreview := modal.(*previewModal); wasPreview && !m.previewOpen() {
		m.cancelPreview()
	}
	if m.sel != before {
		cmd = tea.Batch(cmd, m.schedulePreview())
	}
	// Moments that start an animation: a dialog opens, a list appears, the
	// quit chord arms.
	if m.modal != nil && m.modal != modal {
		m.modalAt = m.now()
	}
	if m.screen != scr || m.cur != cur {
		m.revealAt, m.slideAt, m.slideDir = m.now(), m.now(), 1
		if m.screen == scrHosts {
			m.slideDir = -1
		}
	} else if m.sel != before || m.hostSel != hostSel {
		m.selAt, m.selFrom = m.now(), selIdx
		if m.screen == scrHosts {
			m.selFrom = hostSel
		}
	}
	if m.quitArmed && !armed {
		m.quitAt = m.now()
	}
	return m, tea.Batch(cmd, m.startTimers())
}

func (m *Model) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case execInputFailedMsg:
		m.inputErr = msg.err
		return tea.Quit
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.syncSel()
		return nil
	case tea.BackgroundColorMsg:
		m.dark = msg.IsDark()
		m.colors.bg = msg.Color
		return nil
	case tea.ForegroundColorMsg:
		m.colors.fg = msg.Color
		return nil
	case uv.UnknownOscEvent:
		m.colors.onOSC(string(msg))
		return nil
	case tea.ColorProfileMsg:
		m.truecolor = msg.Profile == colorprofile.TrueColor
		m.richColor = m.truecolor || msg.Profile == colorprofile.ANSI256
		return nil
	case tea.FocusMsg:
		m.focused = true
		return nil
	case tea.BlurMsg:
		m.focused = false
		return nil
	case animTickMsg:
		m.ticking = false
		m.logoClock += msg.d
		return nil
	case repoOriginMsg:
		if m.repoOrigin == "" {
			m.repoOrigin = msg.origin
		}
		return nil
	case jackMsg:
		return m.onJack()
	case activityMsg:
		m.onActivity(msg)
		return nil
	case activityTickMsg:
		return tea.Batch(m.after(activityEvery, activityTickMsg{}), m.readActivity())
	case tea.KeyPressMsg:
		return m.onKey(msg)
	case tea.MouseClickMsg:
		return m.onClick(msg)
	case tea.MouseWheelMsg:
		return m.onWheel(msg)
	case tea.PasteMsg:
		return m.onPaste(msg.Content)
	case toastTickMsg:
		return m.onToastTick()
	case debugTickMsg, debugDoneMsg:
		return m.onDebugMsg(msg)
	case dialledMsg, connDoneMsg, redialMsg, sessionsMsg, latencyMsg, doctorMsg, factsMsg, routeMsg, savedImagesMsg, refreshTickMsg, latencyTickMsg, factsTickMsg:
		return m.onConn(msg)
	case previewTickMsg:
		if msg.seq == m.preview.seq {
			return m.peek()
		}
		return nil
	case peekMsg:
		m.onPeek(msg)
		return nil
	case opDoneMsg:
		return m.onOpDone(msg)
	case hookWarnMsg:
		return m.onHookWarn(msg)
	case setupWarnMsg:
		return m.toastSetupWarn(msg.warn)
	case answerSavedMsg:
		return m.onAnswerSaved(msg)
	case shellDoneMsg:
		if msg.err != nil {
			var ue *client.UserError
			if errors.As(msg.err, &ue) {
				return m.toastErr(msg.err)
			}
			return m.toastErr(&client.UserError{Msg: "the shell on " + msg.host + " ended with an error: " + msg.err.Error(), Hint: "Open the shell again.", Code: "shell_failed"})
		}
		return nil
	case foldersMsg:
		return m.onFolders(msg)
	case startedMsg:
		return m.onStarted(msg)
	case autoPlacedMsg:
		return m.onAutoPlaced(msg)
	case shellOpenedMsg:
		return m.onShellOpened(msg)
	case editorPreflightMsg:
		return m.onEditorPreflight(msg)
	case sessionEditorOpenedMsg:
		return m.onSessionEditorOpened(msg)
	case resumedMsg:
		return m.onResumed(msg)
	case stoppedMsg:
		return m.onStopped(msg)
	case attachDoneMsg:
		return m.onAttachEnded(msg)
	case hostSavedMsg:
		return m.onHostSaved(msg)
	case setupMsg:
		return m.onSetup(msg)
	case sandboxProbeMsg:
		return m.onSandboxProbe(msg)
	case editorDoneMsg:
		return m.onEditorDone(msg)
	case settingsMsg:
		return m.applySettings(msg.s, msg.warn, msg.seq)
	case sshHostsMsg:
		return m.onSSHHosts(msg)
	case policyLoadedMsg:
		return m.onPolicyLoaded(msg)
	case policyActionMsg:
		return m.onPolicyAction(msg)
	case policyLogLoadedMsg:
		return m.onPolicyLogLoaded(msg)
	case lockdownDoneMsg:
		return m.onLockdownDone(msg)
	}
	switch d := m.modal.(type) {
	case *wizard:
		return d.onMsg(m, msg)
	case *guide:
		return d.onMsg(m, msg)
	}
	return nil
}

// onToastTick drops expired toasts and waits for the next to expire.
func (m *Model) onToastTick() tea.Cmd {
	if m.toasts.expire(m.now()) {
		if d, ok := m.toasts.next(m.now()); ok {
			return m.after(d, toastTickMsg{})
		}
	}
	return nil
}

// onFolders takes folder completions, for the quick start or the form.
func (m *Model) onFolders(msg foldersMsg) tea.Cmd {
	if p := m.prompt; msg.quick && p != nil && p.host == msg.host && p.asked == msg.prefix {
		p.folders = msg.res.Matches
	}
	if d, ok := m.modal.(*newSession); ok && d.host == msg.host && !msg.quick {
		d.setSuggestions(msg.prefix, msg.res)
	}
	return nil
}

// onAttachEnded comes back from an attach, and tells the wizard if it waited for it.
func (m *Model) onAttachEnded(msg attachDoneMsg) tea.Cmd {
	cmd := m.onAttachDone(msg)
	if w, ok := m.modal.(*wizard); ok && w.waiting != "" && w.waiting == msg.id && w.host.Name == msg.host {
		cmd = tea.Batch(cmd, w.afterAttach(m, msg))
	}
	return cmd
}
