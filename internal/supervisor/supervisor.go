package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// Options tunes supervisor intervals, mostly for fast tests. Zero fields use
// their spec defaults.
type Options struct {
	HeartbeatTimeout       time.Duration                              // spec 10.3: 15s
	TickInterval           time.Duration                              // 1s
	SecretsWait            time.Duration                              // 30s
	StopGrace              time.Duration                              // 5s
	MaxRun                 time.Duration                              // optional override for sandbox.max_run (spec 17.6)
	UploadTimeout          time.Duration                              // 15s
	DiskCheckInterval      time.Duration                              // 1m (spec 17.1)
	DiskFreePercent        int                                        // 5% (spec 17.1)
	DiskUsageFunc          func(string) (avail, total int64, ok bool) // optional override for tests
	IdleStop               time.Duration                              // optional override for tests; 0 reads m.Wall.IdleStop
	AlertsPath             string                                     // override alerts config path (optional)
	Egress                 *egress.Client
	EgressStarter          func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error)
	EgressExe              string
	ConverterExe           string
	InProcessSaveConverter bool
	SaveRoomCheck          func(storeDir string, baseImageBytes int64, hostLabel string) error // optional override for image save room checks in tests
	SaveConverterMemoryMax int64                                                               // optional override for jailed save converter scope MemoryMax
	ImageStoreDir          string
	DecoyPaths             []string
	DecoyValues            map[string]string
	Sentinels              map[string]string
	ForkFreezeMaxMS        int                                                                        // optional override for microvm freeze renewal window (default 5000ms)
	ForkCopyFunc           func(parent *host.Manifest, childID string, onProgress func() error) error // optional override for fork copy tests
	CheckpointCooldown     time.Duration                                                              // spec 21.2: 30s between checkpoints
	CheckpointFreezeMaxMS  int                                                                        // optional override for checkpoint freeze watchdog (default 5000ms)
	CloneFileFunc          func(dstPath, srcPath string) (cloned bool, err error)                     // optional override for checkpoint FICLONE tests
	ProbeReflinkFunc       func(dir string) (ok bool, fsName string)                                  // optional override for checkpoint reflink probe tests
	Clock                  func() time.Time                                                           // optional clock for deterministic checkpoint tests
	RestoreMemory          bool                                                                       // restore a paused microvm from paths.MemorySnapshotDir (DX 17)
	ColdSandbox            func() (Sandbox, error)                                                    // optional cold-boot fallback if RestoreMemory fails
	MemoryFallbackReason   string                                                                     // audit detail when an incompatible snapshot fell back before RunWith
	BootTimeout            time.Duration                                                              // optional override for sandbox boot timeout in tests
}

func (o Options) withDefaults() Options {
	if o.HeartbeatTimeout <= 0 {
		o.HeartbeatTimeout = 15 * time.Second
	}
	if o.TickInterval <= 0 {
		o.TickInterval = time.Second
	}
	if o.SecretsWait <= 0 {
		o.SecretsWait = 30 * time.Second
	}
	if o.StopGrace <= 0 {
		o.StopGrace = 5 * time.Second
	}
	return o
}

// Supervisor holds one walled session's trusted state.
type Supervisor struct {
	id                   string
	opt                  Options
	wallNoneSet          bool
	wallNone             bool
	helloTimeoutOverride time.Duration
	idleTimeoutOverride  time.Duration
	writeTimeoutOverride time.Duration
	spawnTimeoutOverride time.Duration
	sbExitWaitOverride   time.Duration
	maxConnsOverride     int
	maxLimitedOverride   int
	log                  *slog.Logger
	audit                *auditLog
	ln                   net.Listener
	peerCheck            bool
	sb                   Sandbox
	link                 *link.Session
	ctl                  *link.Stream
	ctlW                 *proto.Writer
	limiter              *eventLimiter
	alerts               *alerts.Dispatcher

	egressMu       sync.Mutex
	egress         *egress.Client
	egressStop     func()
	decoyTripwires []egress.DecoyTripwire
	decoyFiles     []proto.DecoyFile
	policyMu       sync.Mutex
	sshAgent       *sshAgentStore

	ctlMu        sync.Mutex
	ctlWriteTurn chan struct{}
	ctlNext      atomic.Uint64
	pending      map[uint64]ctlPending

	mu                   sync.Mutex
	m                    *host.Manifest
	sessions             map[string]*sandboxSession
	mem                  host.MemTracker
	res                  host.ResourceSampler
	starting             bool
	guestCtlPorts        bool
	earlyEvents          []guest.Event
	fxQueue              []eventSideEffects
	setupOutputEvents    int
	lifecycleExemptCount int
	secretRules          []redact.Rule
	dirty                bool
	ended                bool
	alertedEnd           bool
	stopping             bool
	pausing              bool
	maxRunPending        bool
	memoryFallback       string
	lastHB               time.Time
	hbSilent             bool
	lastDiskCheck        time.Time
	idleBusyAt           time.Time
	budgetAlerted        bool
	budgetAlertLimit     int64
	held                 []api.HeldRequest
	askPaused            bool
	holdRev              uint64

	saveMu          sync.Mutex
	pulledMu        sync.Mutex
	fxMu            sync.Mutex
	saveImageMu     sync.Mutex
	saveActive      int
	saveClosing     bool
	saveIdleCh      chan struct{}
	forkMu          sync.Mutex
	cpWG            sync.WaitGroup
	cpClosed        bool
	cpRunning       bool
	cpPending       bool
	cpPendingTurnNS int64
	lastCheckpoint  time.Time
	reflinkChecked  bool
	reflinkOK       bool
	closed          bool
	closeSockOnce   sync.Once
	attached        atomic.Int32
	sshOpen         atomic.Int32
	everAttached    atomic.Bool
	idlePauseBusy   atomic.Bool

	wg           sync.WaitGroup
	connMu       sync.Mutex
	conns        map[net.Conn]struct{}
	limitedConns int

	portMu         sync.Mutex
	portGrants     map[int]*portGrant
	hadPortForward bool
	portsClosed    bool

	stopOnce   sync.Once
	stopCh     chan stopRequest
	doneCh     chan struct{}
	ctlDone    chan struct{}
	acceptDone chan struct{}
}

// Run supervises session id using the wall driver recorded in its manifest
// ("chv" via Cloud Hypervisor, "firecracker" via Firecracker, "process" via
// bubblewrap, "gvisor" via upstream runsc, or "plain" for the test driver). It
// returns when the sandbox has ended and the session is stopped, ended or killed.
func Run(id string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate host helper: %w", err)
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		return fmt.Errorf("load manifest: %w", err)
	}
	sb, opt, isMicroVM, err := selectRunTarget(id, exe, m)
	if err != nil {
		return err
	}
	if isMicroVM {
		return runMicroVM(id, exe, m)
	}
	return RunWith(id, sb, opt)
}

func selectRunTarget(id, exe string, m *host.Manifest) (sb Sandbox, opt Options, isMicroVM bool, err error) {
	driver := ""
	if m != nil && m.Wall != nil {
		driver = m.Wall.Driver
	}
	switch driver {
	case chv.DriverName, firecracker.DriverName, nitro.DriverName:
		return nil, Options{}, true, nil
	case "process":
		return NewProcessSandbox(id, exe, m), Options{EgressExe: exe, ConverterExe: exe}, false, nil
	case "gvisor":
		return NewGVisorSandbox(id, exe, m), Options{EgressExe: exe, ConverterExe: exe}, false, nil
	case none.DriverName:
		return NewNoneSandbox(id, exe), Options{}, false, nil
	case "plain":
		return NewPlainSandbox(id, exe, paths.GuestRuntimeDir(id)), Options{}, false, nil
	default:
		return nil, Options{}, false, host.UserError("wall_unavailable",
			fmt.Sprintf("unknown wall driver %q", driver),
			"Check the session manifest or update the host helper.")
	}
}

// RunWith supervises session id over sb. Tests pass mock or in-process
// sandboxes here.
func RunWith(id string, sb Sandbox, opt Options) error {
	opt = opt.withDefaults()
	m, err := host.LoadManifest(id)
	if err != nil {
		return fmt.Errorf("load manifest: %w", err)
	}
	// A fresh supervisor starts with debug off (matching RunHolder).
	m.DebugUntil = nil
	lf, err := host.OpenRotatingLog(paths.SupervisorLog(id))
	if err != nil {
		return err
	}
	defer lf.Close()
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		return err
	}
	defer aud.Close()

	s := &Supervisor{
		id:          id,
		opt:         opt,
		wallNoneSet: true,
		wallNone:    m.Wall != nil && m.Wall.Driver == none.DriverName,
		log:         host.NewSessionLogger(lf),
		audit:       aud,
		sb:          sb,
		m:           m,
		sessions:    map[string]*sandboxSession{id: {id: id, m: m}},
		limiter:     newEventLimiter(MaxCtlEventsPerSec),
		sshAgent:    newSSHAgentStore(),
		pending:     map[uint64]ctlPending{},
		conns:       map[net.Conn]struct{}{},
		portGrants:  map[int]*portGrant{},
		lastHB:      time.Now(),
		stopCh:      make(chan stopRequest, 1),
		doneCh:      make(chan struct{}),
		ctlDone:     make(chan struct{}),
		acceptDone:  make(chan struct{}),
	}
	s.audit.SetErrorHandler(s.handleAuditError)
	s.log.Info("supervisor starting", "session", id, "version", version.Version)
	defer s.closeAllSetupLogs()
	s.recordPreBootMemoryFallback(opt.MemoryFallbackReason)

	if err := s.listen(); err != nil {
		s.log.Error("listen failed", "err", err)
		return err
	}
	defer s.closeSocket()

	if err := s.initDecoys(); err != nil {
		s.log.Error("decoy generation failed", "err", err)
		return err
	}
	defer s.clearDecoys()

	if err := s.initEgress(); err != nil {
		s.log.Error("egress start failed", "err", err)
		code := 127
		reason := api.CleanText(err.Error(), maxDetailRunes)
		if reason == "" {
			reason = "egress proxy failed to start"
		}
		s.mu.Lock()
		s.m.Status = host.Status{State: host.StateErrored, Since: time.Now().UTC(), ExitCode: &code, Reason: reason}
		s.mu.Unlock()
		if serr := s.save(true); serr != nil {
			s.log.Error("final manifest save failed", "err", serr)
		}
		s.emitStartError(reason)
		return err
	}
	defer s.closeEgress()
	defer s.closeSSHAgent()

	restored := host.WasRestored(m)
	secretEnv, notes := s.secretsBeforeStart(restored)

	if err := s.bootSandbox(secretEnv, notes, restored); err != nil {
		s.log.Error("sandbox start failed", "err", err)
		code, source, reason := 127, "", api.CleanText(err.Error(), maxDetailRunes)
		if varDM := (*supply.DigestMismatchError)(nil); errors.As(err, &varDM) {
			source, reason = supply.CodeDigestMismatch, api.CleanText(varDM.Msg, maxDetailRunes)
		}
		if reason == "" {
			reason = "sandbox failed to start"
		}
		s.mu.Lock()
		s.m.Status = host.Status{State: host.StateErrored, Since: time.Now().UTC(), Source: source, ExitCode: &code, Reason: reason}
		s.mu.Unlock()
		if serr := s.save(true); serr != nil {
			s.log.Error("final manifest save failed", "err", serr)
		}
		s.emitStartError(reason)
		_ = s.sb.Kill()
		_ = s.sb.Destroy()
		s.wg.Wait()
		return err
	}
	// Register host-shutdown signals before serving the session socket or
	// publishing the started manifest: otherwise a SIGTERM delivered once
	// waitStarted sees the manifest can hit SIG_DFL while notifyStarted or
	// emitSandboxReady is running, killing the supervisor without saving
	// Source="system" or removing its sockets.
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sig)

	stopMaxRun := s.startMaxRunTimer()
	defer stopMaxRun()

	// Restore any port grants carried by the session's merged policy before
	// acceptLoop opens so the first SSH direct-tcpip or ports check sees them.
	s.mu.Lock()
	startCP := snapshotManifest(s.m)
	s.mu.Unlock()
	s.syncPolicyPorts(&startCP, false)

	// Start serving the session socket and ticks before publishing the started
	// manifest so callers woken by waitStarted always reach a live acceptLoop.
	go s.acceptLoop()
	s.wg.Add(1)
	go s.tickLoop()
	if err := s.save(false); err != nil {
		s.log.Warn("manifest not saved", "err", err)
	}
	s.notifyStarted(restored)
	s.emitSandboxReady()

	sbExit := make(chan Exit, 1)
	go func() { sbExit <- s.sb.Wait() }()

	return s.waitEnd(sig, sbExit)
}

func (s *Supervisor) listen() error {
	sock := paths.Socket(s.id)
	for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock)} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	ln, err := host.ListenPrivate(sock, "the session's socket")
	if err != nil {
		return err
	}
	s.ln = ln
	s.peerCheck = host.InOwnUnit(s.id)
	s.log.Info("session socket open", "peer_check", s.peerCheck)
	return nil
}

func (s *Supervisor) closeSocket() {
	s.closeSockOnce.Do(func() {
		if s.ln != nil {
			_ = s.ln.Close()
		}
		_ = os.Remove(paths.Socket(s.id))
		host.RemoveResourceStats(s.id)
	})
}

func (s *Supervisor) bootSandbox(secretEnv, notes []string, restored bool) error {
	bootTimeout := s.opt.BootTimeout
	if bootTimeout <= 0 {
		bootTimeout = 20 * time.Second
		if s.m != nil && s.m.Wall != nil && isMicroVMDriver(s.m.Wall.Driver) {
			bootTimeout = microvm.DefaultBootTimeout
		}
		if host.HasGuestSeedStage(s.id) && bootTimeout < 2*time.Minute {
			bootTimeout = 2 * time.Minute
		}
	}

	// Initialise unit memory tracking and hold early guest ctl events before
	// starting ctlReadLoop so a fast exit cannot race with MemTracker.Init or
	// record StateErrored before StartResp supplies AgentPID.
	s.mu.Lock()
	s.starting = true
	s.mem.Init(s.id)
	cgroupDir := s.mem.Dir()
	s.mu.Unlock()
	if cgroupDir != "" {
		s.res.Prime(cgroupDir, time.Now())
	}

	if s.opt.RestoreMemory {
		done, err := s.tryRestoreMemoryBeforeColdBoot(bootTimeout, secretEnv)
		if done || err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()

	t0 := time.Now()
	conn, err := s.sb.Start(ctx)
	if err != nil {
		return err
	}
	s.recordSandboxSlot()
	tSB := time.Now()
	s.link = link.New(conn, link.Supervisor, link.Options{})
	ctl, err := s.link.Open(ctx, link.KindCtl, nil)
	if err != nil {
		_ = s.link.Close()
		if sr, ok := s.sb.(interface{ Stderr() string }); ok {
			if msg := sr.Stderr(); msg != "" {
				return fmt.Errorf("open ctl stream: %w (%s)", err, api.CleanText(msg, 240))
			}
		}
		return fmt.Errorf("open ctl stream: %w", err)
	}
	tCtl := time.Now()
	s.ctl = ctl
	s.ctlW = proto.NewWriter(ctl)
	// Start the alert dispatcher before ctlReadLoop so fast agent exits never
	// miss their alert.
	s.initAlerts()
	s.wg.Add(2)
	go s.ctlReadLoop()
	go s.linkAcceptLoop()

	startReq, err := s.buildStartReq(secretEnv, notes)
	if err != nil {
		clear(secretEnv)
		s.clearDecoyFiles()
		s.closeAlerts()
		_ = s.link.Close()
		return err
	}
	if startReq.RunHook != "" {
		s.mu.Lock()
		if primary := s.sessions[s.id]; primary != nil {
			primary.setupPending = true
		}
		s.mu.Unlock()
	}
	resp, err := s.ctlCall(ctx, "start", startReq)
	// Clear in-memory secret and decoy copies as soon as start has been sent.
	clear(secretEnv)
	clear(startReq.Secrets)
	clear(startReq.DecoyFiles)
	s.clearDecoyFiles()
	if err != nil {
		s.closeAlerts()
		_ = s.link.Close()
		return err
	}
	if !resp.OK {
		s.closeAlerts()
		_ = s.link.Close()
		ce := cleanGuestError(resp.Error, "start_failed", "guest start failed", "Check the session logs.")
		return ce
	}
	var sr guest.StartResp
	if err := json.Unmarshal(resp.Result, &sr); err != nil || sr.AgentPID <= 0 {
		s.closeAlerts()
		_ = s.link.Close()
		return errors.New("guest start reply did not include an agent PID")
	}
	s.finishStart(sr, restored)
	host.RemoveGuestSeedStage(s.id)
	s.logBootTimings(t0, tSB, tCtl)
	return nil
}
