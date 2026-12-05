package mutagen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

const (
	daemonStartTimeout = 30 * time.Second
	syncCreateTimeout  = 60 * time.Second
	syncFlushTimeout   = 60 * time.Second
	syncStopFlushWait  = 4 * time.Second
	syncTerminateWait  = 6 * time.Second
	syncCleanupTimeout = 20 * time.Second
	mutagenWaitDelay   = 2 * time.Second
)

// SyncWarningText is printed once the first time the user starts --sync
// (decision 0061).
const SyncWarningText = "Warning: --sync keeps this folder in live two-way sync; the agent's writes, including planted files, land in your laptop folder at once."

// StartOptions configures a live two-way Mutagen sync over ssh-proxy (P2.15).
type StartOptions struct {
	StateDir        string
	HomeDir         string
	ProxyBin        string
	ExePath         string
	HostName        string
	SessionID       string
	SessionName     string
	LaptopDir       string
	RemoteWorkspace string
	RemoteHome      string
	// Ignore lists extra Mutagen --ignore patterns (such as private files left
	// behind on the laptop during mirroring, decision 0067).
	Ignore []string
	Stderr io.Writer
	// BinOverride optionally overrides the Mutagen binary path (used by tests).
	BinOverride string
	// SkipSSHSetup skips OpenSSH/ssh-config checks (used by unit tests with
	// mock Mutagen binaries).
	SkipSSHSetup bool
}

// ActiveSync records one managed Mutagen sync session on disk so `stop` and
// `rm` can tear it down cleanly even from another terminal.
type ActiveSync struct {
	Name       string    `json:"name"`
	Generation string    `json:"generation,omitempty"`
	Host       string    `json:"host"`
	SessionID  string    `json:"session_id"`
	Target     string    `json:"target"`
	LaptopDir  string    `json:"laptop_dir"`
	RemoteDir  string    `json:"remote_dir"`
	StartedAt  time.Time `json:"started_at"`
	MutagenBin string    `json:"mutagen_bin,omitempty"`
}

// Handle represents one live Mutagen sync session started for `--sync`.
type Handle struct {
	mu         sync.Mutex
	stopped    bool
	name       string
	generation string
	target     string
	dataDir    string
	bin        string
	env        []string
	host       string
	sessID     string
	stateDir   string
}

// Name returns the deterministic Mutagen session name.
func (h *Handle) Name() string {
	if h == nil {
		return ""
	}
	return h.name
}

// Stop flushes best-effort and permanently terminates the Mutagen sync session,
// removing its state entry and stopping the private daemon if no syncs remain.
// If termination fails, the handle stays retryable and state records remain.
// If another caller already stopped or replaced this session generation, Stop
// is an idempotent no-op that leaves the replacement sync intact.
func (h *Handle) Stop(ctx context.Context) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return nil
	}
	baseCtx := ctx
	if baseCtx.Err() != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	lockCtx, cancel := context.WithTimeout(baseCtx, sessionLockTimeout)
	defer cancel()
	err := withSessionLock(lockCtx, h.dataDir, h.name, func() error {
		owned, err := ownsSyncGeneration(lockCtx, h.dataDir, h.name, h.generation)
		if err != nil {
			return err
		}
		if !owned {
			return nil
		}
		return stopManagedSyncLocked(baseCtx, h.dataDir, h.bin, h.env, h.name, h.target, h.generation)
	})
	if err != nil {
		return err
	}
	h.stopped = true
	return nil
}

// Start ensures pinned Mutagen and ssh-proxy config are ready, starts the
// private Mutagen daemon, creates a live two-way sync session over
// `<sessionID>.<host>.<brand>:<remoteWorkspace>`, flushes the initial cycle,
// and returns a Handle whose Stop terminates it cleanly.
func Start(ctx context.Context, opt StartOptions) (*Handle, error) {
	if opt.Stderr == nil {
		opt.Stderr = io.Discard
	}
	if err := validateStartOptions(opt); err != nil {
		return nil, err
	}
	bin := opt.BinOverride
	if bin == "" {
		var err error
		bin, err = EnsurePinned(ctx, opt.Stderr)
		if err != nil {
			return nil, err
		}
	}
	dataDir := DataDir(opt.StateDir)
	if err := ensurePrivateDir(dataDir); err != nil {
		return nil, &client.UserError{
			Msg:  "refused unsafe Mutagen state directory: " + client.CleanLine(err.Error()),
			Hint: "Remove or fix permissions (chmod 0700) on " + client.CleanPath(dataDir) + ", or set XDG_RUNTIME_DIR to a private folder.",
			Code: "sync_failed",
		}
	}
	target := fmt.Sprintf("%s.%s.%s", opt.SessionID, opt.HostName, brand.Name)
	homesPath := HomesPath(dataDir)
	remoteHome := opt.RemoteHome
	remoteWorkspace := opt.RemoteWorkspace

	sshBinDir := ""
	if !opt.SkipSSHSetup {
		var cfgPath string
		var err error
		sshBinDir, cfgPath, err = prepareSyncSSH(ctx, opt, dataDir, homesPath)
		if err != nil {
			return nil, err
		}
		probedHome, probedPwd, err := waitSSHExecReady(ctx, cfgPath, target)
		if err != nil {
			return nil, &client.UserError{
				Msg:  "could not reach the session over SSH for live two-way sync: " + client.CleanLine(err.Error()),
				Hint: fmt.Sprintf("Check %s host doctor %s, or run without --sync to pull changes on detach.", brand.Name, opt.HostName),
				Code: "sync_failed",
			}
		}
		if remoteHome == "" && probedHome != "" {
			remoteHome = probedHome
		}
		if (remoteWorkspace == "" || !strings.HasPrefix(remoteWorkspace, "/")) && probedPwd != "" {
			remoteWorkspace = probedPwd
		}
	}
	if remoteHome == "" {
		remoteHome = "/home/agent"
	}
	if remoteWorkspace == "" || !strings.HasPrefix(remoteWorkspace, "/") {
		return nil, &client.UserError{
			Msg:  "could not determine the remote session folder for live sync",
			Hint: "Run without --sync to use pull instead.",
			Code: "sync_failed",
		}
	}
	name := SessionName(opt.HostName, opt.SessionID)
	var handle *Handle
	if err := withSessionLock(ctx, dataDir, name, func() error {
		var err error
		handle, err = startSyncLocked(ctx, opt, dataDir, homesPath, target, remoteHome, remoteWorkspace, bin, sshBinDir, name)
		return err
	}); err != nil {
		return nil, err
	}
	return handle, nil
}

func startSyncLocked(ctx context.Context, opt StartOptions, dataDir, homesPath, target, remoteHome, remoteWorkspace, bin, sshBinDir, name string) (*Handle, error) {
	gen, err := randomGeneration()
	if err != nil {
		return nil, err
	}
	// Validate state registries before starting the daemon or terminating an
	// existing sync so corrupt/unreadable registries fail closed without
	// mutating live state.
	if err := validateStartState(ctx, dataDir, homesPath); err != nil {
		return nil, &client.UserError{
			Msg:  "could not record live sync state: " + client.CleanLine(err.Error()),
			Hint: "Check permissions on your client state folder, or run without --sync to pull changes on detach.",
			Code: "sync_failed",
		}
	}
	env := mutagenEnv(dataDir, sshBinDir)
	if err := runMutagen(ctx, daemonStartTimeout, bin, env, "daemon", "start"); err != nil {
		return nil, &client.UserError{
			Msg:  "could not start the Mutagen sync daemon: " + client.CleanLine(err.Error()),
			Hint: "Run without --sync to use pull instead.",
			Code: "sync_failed",
		}
	}

	// Terminate any existing or stale session of the same name before
	// overwriting its recorded generation in sessions.json; if termination
	// fails, preserve the existing record so its owner can still stop it.
	if err := runMutagen(ctx, syncTerminateWait, bin, env, "sync", "terminate", name); err != nil && !isMissingSyncError(err) {
		return nil, &client.UserError{
			Msg:  "could not stop the previous live sync before restarting: " + client.CleanLine(err.Error()),
			Hint: fmt.Sprintf("Check %s host doctor %s, or run without --sync to pull changes on detach.", brand.Name, opt.HostName),
			Code: "sync_failed",
		}
	}

	rec := ActiveSync{
		Name:       name,
		Generation: gen,
		Host:       opt.HostName,
		SessionID:  opt.SessionID,
		Target:     target,
		LaptopDir:  opt.LaptopDir,
		RemoteDir:  remoteWorkspace,
		StartedAt:  time.Now().UTC(),
		MutagenBin: bin,
	}
	if err := registerStartState(ctx, dataDir, homesPath, target, remoteHome, rec); err != nil {
		stopDaemonIfNoOtherActive(ctx, dataDir, bin, env, name)
		return nil, &client.UserError{
			Msg:  "could not record live sync state: " + client.CleanLine(err.Error()),
			Hint: "Check permissions on your client state folder, or run without --sync to pull changes on detach.",
			Code: "sync_failed",
		}
	}
	// Re-ensure the daemon is running now that rec is registered in sessions.json
	// so a concurrent Stop of the last prior session cannot leave sync create
	// without a daemon. Because sync create has not run yet, unregister directly
	// on failure instead of running sync terminate against an unavailable daemon.
	if err := runMutagen(ctx, daemonStartTimeout, bin, env, "daemon", "start"); err != nil {
		unregisterStartStateLocked(ctx, dataDir, bin, env, name, target, gen)
		return nil, &client.UserError{
			Msg:  "could not start the Mutagen sync daemon: " + client.CleanLine(err.Error()),
			Hint: "Run without --sync to use pull instead.",
			Code: "sync_failed",
		}
	}

	createArgs := buildSyncCreateArgs(opt, name, target+":"+remoteWorkspace)
	if err := createSyncWithRetry(ctx, bin, env, name, createArgs); err != nil {
		cleanupFailedStartLocked(ctx, dataDir, bin, env, name, target, gen)
		return nil, &client.UserError{
			Msg:  "could not start live two-way sync: " + client.CleanLine(err.Error()),
			Hint: fmt.Sprintf("Check %s host doctor %s, or run without --sync to pull changes on detach.", brand.Name, opt.HostName),
			Code: "sync_failed",
		}
	}
	if err := runMutagen(ctx, syncFlushTimeout, bin, env, "sync", "flush", name); err != nil {
		cleanupFailedStartLocked(ctx, dataDir, bin, env, name, target, gen)
		return nil, &client.UserError{
			Msg:  "initial live sync failed: " + client.CleanLine(err.Error()),
			Hint: "Run without --sync to bring changes home with pull instead.",
			Code: "sync_failed",
		}
	}
	return &Handle{
		name:       name,
		generation: gen,
		target:     target,
		dataDir:    dataDir,
		bin:        bin,
		env:        env,
		host:       opt.HostName,
		sessID:     opt.SessionID,
		stateDir:   opt.StateDir,
	}, nil
}

func buildSyncCreateArgs(opt StartOptions, name, remoteSpec string) []string {
	args := []string{
		"sync", "create",
		"--name", name,
		"--label", brand.Name + "-session=" + opt.SessionID,
		"--label", brand.Name + "-host=" + opt.HostName,
		"--no-global-configuration",
		"--mode", "two-way-safe",
		"--symlink-mode", "ignore",
		"--ignore-vcs",
	}
	for _, pat := range opt.Ignore {
		if pat = strings.TrimSpace(pat); pat != "" {
			args = append(args, "--ignore", pat)
		}
	}
	return append(args, opt.LaptopDir, remoteSpec)
}

func cleanupFailedStartLocked(ctx context.Context, dataDir, bin string, env []string, name, target, generation string) {
	if bin != "" {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncCleanupTimeout)
		err := runMutagen(cleanCtx, syncTerminateWait, bin, env, "sync", "terminate", name)
		cancel()
		if err != nil && !isMissingSyncError(err) {
			// Leave sessions.json and homes.json intact so a later stop or rm
			// can still find and terminate the live sync session.
			return
		}
	}
	unregisterStartStateLocked(ctx, dataDir, bin, env, name, target, generation)
}

func validateStartOptions(opt StartOptions) error {
	if opt.StateDir == "" || opt.HostName == "" || opt.SessionID == "" {
		return errors.New("sync requires state dir, host name and session ID")
	}
	if opt.LaptopDir == "" || !filepath.IsAbs(opt.LaptopDir) {
		return errors.New("sync requires an absolute laptop folder path")
	}
	if opt.SkipSSHSetup && (opt.RemoteWorkspace == "" || !strings.HasPrefix(opt.RemoteWorkspace, "/")) {
		return errors.New("sync requires an absolute remote workspace path")
	}
	return nil
}

func prepareSyncSSH(ctx context.Context, opt StartOptions, dataDir, homesPath string) (binDir, cfgPath string, err error) {
	if err := client.CheckLocalOpenSSH(ctx); err != nil {
		var ue *client.UserError
		if errors.As(err, &ue) {
			return "", "", err
		}
		return "", "", fmt.Errorf("check local OpenSSH: %w", err)
	}
	key, err := sshconfig.EnsureHostKey(opt.StateDir)
	if err != nil {
		return "", "", fmt.Errorf("prepare ssh-proxy host key: %w", err)
	}
	homeDir := opt.HomeDir
	if homeDir == "" {
		homeDir, err = os.UserHomeDir()
		if err != nil || homeDir == "" {
			return "", "", errors.New("could not find home directory for ssh-config")
		}
	}
	proxyBin := opt.ProxyBin
	if proxyBin == "" && opt.ExePath != "" {
		proxyBin = opt.ExePath
	}
	cfgPath, _, err = sshconfig.WriteFiles(homeDir, key, proxyBin)
	if err != nil {
		return "", "", fmt.Errorf("write ssh-proxy config: %w", err)
	}
	exePath := opt.ExePath
	if exePath == "" {
		exePath, err = os.Executable()
		if err != nil {
			return "", "", fmt.Errorf("locate client executable: %w", err)
		}
	}
	binDir, err = WriteSSHWrappers(dataDir, exePath, cfgPath, homesPath)
	if err != nil {
		return "", "", err
	}
	return binDir, cfgPath, nil
}

// StopForSession terminates any active Mutagen sync for (hostName, sessionID).
// It is a fast no-op when no sync is recorded for that session.
func StopForSession(ctx context.Context, stateDir, hostName, sessionID string) error {
	if stateDir == "" || hostName == "" || sessionID == "" {
		return nil
	}
	dataDir := DataDir(stateDir)
	if _, err := os.Lstat(dataDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat Mutagen state dir: %w", err)
	}
	sessPath := SessionsPath(dataDir)
	name := SessionName(hostName, sessionID)
	return withSessionLock(ctx, dataDir, name, func() error {
		var match *ActiveSync
		if err := withStateLock(ctx, dataDir, func() error {
			list, err := loadActiveSyncs(sessPath)
			if err != nil {
				return err
			}
			for i := range list {
				if list[i].Name == name || (list[i].Host == hostName && list[i].SessionID == sessionID) {
					found := list[i]
					match = &found
					break
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if match == nil {
			return nil
		}
		bin := match.MutagenBin
		if bin == "" {
			bin = PinnedBinary()
		}
		sshBinDir := filepath.Join(dataDir, "sshbin")
		if _, err := os.Stat(sshBinDir); err != nil {
			sshBinDir = ""
		}
		return stopManagedSyncLocked(ctx, dataDir, bin, mutagenEnv(dataDir, sshBinDir), match.Name, match.Target, match.Generation)
	})
}

func isMissingSyncError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unable to locate") || strings.Contains(msg, "no matching")
}

func stopManagedSync(ctx context.Context, dataDir, bin string, env []string, name, target string) error {
	baseCtx := ctx
	if baseCtx.Err() != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	lockCtx, cancel := context.WithTimeout(baseCtx, sessionLockTimeout)
	defer cancel()
	return withSessionLock(lockCtx, dataDir, name, func() error {
		return stopManagedSyncLocked(baseCtx, dataDir, bin, env, name, target, "")
	})
}

func stopManagedSyncLocked(ctx context.Context, dataDir, bin string, env []string, name, target, generation string) error {
	baseCtx := ctx
	if baseCtx.Err() != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	if bin != "" {
		// Best-effort short flush before terminating; ignore errors when the
		// remote session has already stopped.
		_ = runMutagen(baseCtx, syncStopFlushWait, bin, env, "sync", "flush", name)
		if err := runMutagen(baseCtx, syncTerminateWait, bin, env, "sync", "terminate", name); err != nil {
			if !isMissingSyncError(err) {
				return err
			}
		}
	}
	lockCtx, cancel := context.WithTimeout(baseCtx, stateLockTimeout)
	defer cancel()
	return withStateLock(lockCtx, dataDir, func() error {
		remaining, removed, err := removeSyncStateUnlocked(dataDir, name, target, generation)
		if err != nil {
			return err
		}
		if removed && remaining == 0 && bin != "" {
			_ = runMutagen(baseCtx, syncTerminateWait, bin, env, "daemon", "stop")
		}
		return nil
	})
}
