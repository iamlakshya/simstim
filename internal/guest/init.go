package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// HeartbeatInterval is how often guest init emits a heartbeat event on ctl.
var HeartbeatInterval = 5 * time.Second

// linkFD is the file descriptor inherited from the supervisor's socket pair.
const linkFD = 3

// Run is the entry point of `<helper> wall-init` with no extra arguments.
func Run() error { return RunArgs(nil) }

// RunArgs is the entry point of `<helper> wall-init [args...]`. Inside a
// microvm (PID 1 or --self-test) it mounts the verified rootfs and serves over
// AF_VSOCK; otherwise it applies Landlock (when configured) and attaches fd 3.
func RunArgs(args []string) error {
	wallMode, err := parseWallFlag(args)
	if err != nil {
		return err
	}
	wallNone := wallMode == api.LevelNone
	if !wallNone {
		if handled, err := maybeRunMicroVM(args); handled {
			return err
		}
		if err := applyWallLandlock(); err != nil {
			return err
		}
	}
	f := os.NewFile(linkFD, "link")
	if f == nil {
		return errors.New("guest: no link socket on fd 3. Try: start sessions through the supervisor")
	}
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("guest: attach to link fd 3: %w. Try: start sessions through the supervisor", err)
	}
	runDir := os.Getenv(brand.Env("GUEST_RUN_DIR"))
	if runDir == "" {
		runDir = filepath.Join("/run", brand.Name)
	}
	opts := RunOptions{WallNone: wallNone}
	if !wallNone {
		opts.Proxy = os.Getenv(brand.Env("GUEST_PROXY")) == "1"
		opts.DNS = os.Getenv(brand.Env("GUEST_DNS")) == "1"
		opts.DNSAddr = os.Getenv(brand.Env("GUEST_DNS_ADDR"))
		opts.IsolatedPIDNS = os.Getenv(brand.Env("GUEST_ISOLATED_PIDNS")) == "1"
	}
	_ = os.Unsetenv(brand.Env("GUEST_PROXY"))
	_ = os.Unsetenv(brand.Env("GUEST_DNS"))
	_ = os.Unsetenv(brand.Env("GUEST_DNS_ADDR"))
	_ = os.Unsetenv(brand.Env("GUEST_ISOLATED_PIDNS"))
	return RunConnWithOptions(conn, runDir, opts)
}

type managedHolder struct {
	id             string
	sock           string
	cwd            string
	workspaceGuest string
	env            []string
	holderPID      int
	agentPID       int
	cols           int
	rows           int
	state          string
	source         string
	reason         string
	fullScreen     bool
	cmd            *exec.Cmd
	done           chan struct{}
}

type runner struct {
	runDir string
	opts   RunOptions

	sessMu sync.RWMutex
	sess   *link.Session

	mu                sync.Mutex
	ctlW              *proto.Writer
	initialized       bool
	primarySession    string
	requireUnit       bool
	holders           map[string]*managedHolder
	stoppingHolders   map[*managedHolder]struct{}
	starting          map[string]*startingHolder
	stopping          bool
	startWG           sync.WaitGroup
	execWG            sync.WaitGroup
	activeExecs       map[uint64]context.CancelFunc
	activeExecSeq     uint64
	bgWG              sync.WaitGroup
	managed           map[int]struct{}
	execPGIDs         map[int]uint64
	execPGIDSeq       uint64
	baseEnv           []string
	baseCwd           string
	guestHome         string
	workspaceGuest    string
	cacheDirs         []string
	proxyURL          string
	caPath            string
	caBundlePath      string
	keepFiles         []string
	keepRestoreFailed bool
	sshAgent          *SSHAgentBridge
	execs             map[string]*pendingExec
	freezer           *fsFreezer
	shutdownOnce      sync.Once
	shutdownDone      chan struct{}

	paused         atomic.Bool
	acceptMu       sync.Mutex
	acceptStarted  bool
	acceptClosed   bool
	acceptDone     chan struct{}
	nextConn       net.Conn
	nextConnNotify chan struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
}

// RunConn runs guest init over conn using runDir for local guest sockets,
// manifests, logs and uploaded paste files.
func RunConn(conn net.Conn, runDir string) error {
	return RunConnWithOptions(conn, runDir, RunOptions{})
}

// RunConnWithOptions runs guest init over conn with optional guest loopback
// proxy forwarding over KindEgress link streams.
func RunConnWithOptions(conn net.Conn, runDir string, opts RunOptions) error {
	if opts.MicroVM {
		if err := chownMicroVMDir(runDir, 0, 0, 0o755); err != nil {
			_ = conn.Close()
			return err
		}
	} else if err := paths.EnsurePrivateDir(runDir); err != nil {
		_ = conn.Close()
		return err
	}
	if opts.WallNone {
		lockFile, err := lockWallNoneRunDir(runDir)
		if err != nil {
			_ = conn.Close()
			return err
		}
		defer lockFile.Close()
	} else if err := writeBrowserHelper(runDir, opts.MicroVM); err != nil {
		_ = conn.Close()
		return err
	}
	r := &runner{
		runDir:          runDir,
		opts:            opts,
		holders:         map[string]*managedHolder{},
		stoppingHolders: map[*managedHolder]struct{}{},
		starting:        map[string]*startingHolder{},
		managed:         map[int]struct{}{},
		execs:           map[string]*pendingExec{},
		freezer:         newFSFreezer(opts),
		shutdownDone:    make(chan struct{}),
		nextConnNotify:  make(chan struct{}, 1),
		stopCh:          make(chan struct{}),
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	firstSess := link.New(conn, link.Guest, link.Options{})
	r.setSess(firstSess)

	var wg sync.WaitGroup
	svc, err := startLoopbackServices(runCtx, r, opts, &wg)
	if err != nil {
		runCancel()
		_ = firstSess.Close()
		wg.Wait()
		return err
	}

	reapStop := startReaper(func(pid int) bool {
		return r.isManaged(pid) || (opts.ExtraManaged != nil && opts.ExtraManaged(pid))
	})
	defer reapStop()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sig)

	sigDone := make(chan struct{})
	go func() {
		defer close(sigDone)
		select {
		case <-sig:
			r.paused.Store(false)
			r.shutdown(3 * time.Second)
			runCancel()
		case <-r.stopCh:
			runCancel()
		case <-runCtx.Done():
		}
	}()

	r.runLinkLoop(runCtx, firstSess, &wg)
	r.shutdown(3 * time.Second)
	runCancel()
	<-sigDone
	r.stopPauseAcceptor()
	r.closeSSHAgent()
	svc.close()
	if sess := r.currentSess(); sess != nil {
		_ = sess.Close()
	}
	wg.Wait()
	r.bgWG.Wait()
	return nil
}

func (r *runner) serveCtl(runCtx, connCtx context.Context, swapped *atomic.Bool, st *link.Stream) {
	defer st.Close()
	w := proto.NewWriter(st)
	r.mu.Lock()
	r.ctlW = w
	r.mu.Unlock()

	hbStop := make(chan struct{})
	hbDone := make(chan struct{})
	go r.runCtlHeartbeats(connCtx, hbStop, hbDone)
	defer func() {
		close(hbStop)
		<-hbDone
		r.mu.Lock()
		if r.ctlW == w {
			r.ctlW = nil
		}
		r.mu.Unlock()
		if !swapped.Load() && !r.paused.Load() {
			r.signalStop()
		}
	}()

	rd := bufio.NewReaderSize(st, 64<<10)
	for {
		f, err := proto.Read(rd)
		if err != nil {
			return
		}
		if f.Type != proto.TRequest {
			continue
		}
		var req proto.Request
		if err := json.Unmarshal(f.Payload, &req); err != nil {
			continue
		}
		r.handleCtlRequest(runCtx, w, req)
	}
}

func (r *runner) handleCtlRequest(ctx context.Context, w *proto.Writer, req proto.Request) {
	reply := func(v any, perr *proto.Error) {
		resp := proto.Response{ID: req.ID, OK: perr == nil, Error: perr}
		if v != nil {
			raw, err := json.Marshal(v)
			if err != nil {
				resp.OK = false
				resp.Error = &proto.Error{
					Code:    "internal",
					Message: fmt.Sprintf("encode ctl response: %v", err),
					Hint:    "Retry the operation or check the guest log.",
				}
			} else {
				resp.Result = raw
			}
		}
		if err := w.WriteJSON(proto.TResponse, resp); err != nil {
			fallback := proto.Response{
				ID: req.ID,
				OK: false,
				Error: &proto.Error{
					Code:    "internal",
					Message: fmt.Sprintf("write ctl response: %v", err),
					Hint:    "Retry with a smaller request or inspect the guest log.",
				},
			}
			_ = w.WriteJSON(proto.TResponse, fallback)
		}
	}
	switch req.Op {
	case "start":
		var a StartReq
		if err := json.Unmarshal(req.Args, &a); err != nil {
			reply(nil, &proto.Error{Code: "bad_request", Message: "invalid start request", Hint: "Update the host helper."})
			return
		}
		startReplied := make(chan struct{})
		res, perr := r.startHolder(ctx, a, startReplied)
		reply(res, perr)
		close(startReplied)
	case "stop":
		var a StopReq
		_ = json.Unmarshal(req.Args, &a)
		grace := time.Duration(a.GraceMS) * time.Millisecond
		if grace <= 0 {
			grace = 5 * time.Second
		}
		// Claim shutdownOnce synchronously with the requested grace before
		// replying so a subsequent SIGTERM cannot shorten the grace period.
		r.beginShutdown(grace)
		reply(map[string]any{}, nil)
	default:
		r.handleMoreCtl(ctx, reply, req)
	}
}
