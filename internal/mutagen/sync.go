package mutagen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
)

const (
	daemonStartTimeout = 30 * time.Second
	syncCreateTimeout  = 60 * time.Second
	syncFlushTimeout   = 60 * time.Second
	syncStopFlushWait  = 4 * time.Second
	syncTerminateWait  = 6 * time.Second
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
	mu       sync.Mutex
	stopped  bool
	name     string
	target   string
	dataDir  string
	bin      string
	env      []string
	host     string
	sessID   string
	stateDir string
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
func (h *Handle) Stop(ctx context.Context) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return nil
	}
	h.stopped = true
	h.mu.Unlock()

	return stopManagedSync(ctx, h.dataDir, h.bin, h.env, h.name, h.target)
}

// WarnOnce writes SyncWarningText to w once per stateDir using an atomic
// marker file, returning true when the warning was emitted.
func WarnOnce(stateDir string, w io.Writer) bool {
	if w == nil || stateDir == "" {
		return false
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		fmt.Fprintln(w, SyncWarningText)
		return true
	}
	marker := filepath.Join(stateDir, "sync-warned")
	f, err := os.OpenFile(filepath.Clean(marker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false
		}
		fmt.Fprintln(w, SyncWarningText)
		return true
	}
	_, _ = f.WriteString("warned\n")
	_ = f.Close()
	fmt.Fprintln(w, SyncWarningText)
	return true
}

// SessionName builds a deterministic, Mutagen-safe session name for (host, id).
func SessionName(hostName, sessionID string) string {
	return sanitizeSyncName(brand.Name + "-" + hostName + "-" + sessionID)
}

func sanitizeSyncName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if s == "" {
		return brand.Name + "-sync"
	}
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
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
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create Mutagen data dir: %w", err)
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
	if err := SaveSessionHome(homesPath, target, remoteHome); err != nil {
		return nil, err
	}
	env := mutagenEnv(dataDir, sshBinDir)
	if err := runMutagen(ctx, daemonStartTimeout, bin, env, "daemon", "start"); err != nil {
		return nil, &client.UserError{
			Msg:  "could not start the Mutagen sync daemon: " + client.CleanLine(err.Error()),
			Hint: "Run without --sync to use pull instead.",
			Code: "sync_failed",
		}
	}

	name := SessionName(opt.HostName, opt.SessionID)
	// Clear any stale session of the same name before creating a fresh sync.
	_ = runMutagen(ctx, syncTerminateWait, bin, env, "sync", "terminate", name)

	remoteSpec := target + ":" + remoteWorkspace
	createArgs := []string{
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
			createArgs = append(createArgs, "--ignore", pat)
		}
	}
	createArgs = append(createArgs, opt.LaptopDir, remoteSpec)
	if err := createSyncWithRetry(ctx, bin, env, name, createArgs); err != nil {
		_ = runMutagen(ctx, syncTerminateWait, bin, env, "sync", "terminate", name)
		RemoveSessionHome(homesPath, target)
		return nil, &client.UserError{
			Msg:  "could not start live two-way sync: " + client.CleanLine(err.Error()),
			Hint: fmt.Sprintf("Check %s host doctor %s, or run without --sync to pull changes on detach.", brand.Name, opt.HostName),
			Code: "sync_failed",
		}
	}
	if err := runMutagen(ctx, syncFlushTimeout, bin, env, "sync", "flush", name); err != nil {
		_ = runMutagen(ctx, syncTerminateWait, bin, env, "sync", "terminate", name)
		RemoveSessionHome(homesPath, target)
		return nil, &client.UserError{
			Msg:  "initial live sync failed: " + client.CleanLine(err.Error()),
			Hint: "Run without --sync to bring changes home with pull instead.",
			Code: "sync_failed",
		}
	}

	_ = recordActiveSync(SessionsPath(dataDir), ActiveSync{
		Name:       name,
		Host:       opt.HostName,
		SessionID:  opt.SessionID,
		Target:     target,
		LaptopDir:  opt.LaptopDir,
		RemoteDir:  remoteWorkspace,
		StartedAt:  time.Now().UTC(),
		MutagenBin: bin,
	})
	return &Handle{
		name:     name,
		target:   target,
		dataDir:  dataDir,
		bin:      bin,
		env:      env,
		host:     opt.HostName,
		sessID:   opt.SessionID,
		stateDir: opt.StateDir,
	}, nil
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
	if err := sshserve.CheckOpenSSH(ctx, "ssh"); errors.Is(err, sshserve.ErrOldOpenSSH) {
		return "", "", &client.UserError{
			Msg:  "This ssh passes shell characters in host names to ProxyCommand",
			Hint: "Update OpenSSH to 9.6 or later.",
			Code: "ssh_old",
		}
	} else if err != nil {
		return "", "", fmt.Errorf("check local OpenSSH: %w", err)
	}
	key, err := sshserve.EnsureHostKey(opt.StateDir)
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
		proxyBin = client.ShellWord(opt.ExePath)
	}
	cfgPath, _, err = sshserve.WriteFiles(homeDir, key, proxyBin)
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
	list := loadActiveSyncs(SessionsPath(dataDir))
	name := SessionName(hostName, sessionID)
	var match *ActiveSync
	for i := range list {
		if list[i].Name == name || (list[i].Host == hostName && list[i].SessionID == sessionID) {
			match = &list[i]
			break
		}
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
	return stopManagedSync(ctx, dataDir, bin, mutagenEnv(dataDir, sshBinDir), match.Name, match.Target)
}

func stopManagedSync(ctx context.Context, dataDir, bin string, env []string, name, target string) error {
	baseCtx := ctx
	if baseCtx.Err() != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	var termErr error
	if bin != "" {
		// Best-effort short flush before terminating; ignore errors when the
		// remote session has already stopped.
		_ = runMutagen(baseCtx, syncStopFlushWait, bin, env, "sync", "flush", name)
		if err := runMutagen(baseCtx, syncTerminateWait, bin, env, "sync", "terminate", name); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "unable to locate") &&
				!strings.Contains(strings.ToLower(err.Error()), "no matching") {
				termErr = err
			}
		}
	}
	remaining := removeActiveSync(SessionsPath(dataDir), name)
	RemoveSessionHome(HomesPath(dataDir), target)
	if remaining == 0 && bin != "" {
		_ = runMutagen(baseCtx, syncTerminateWait, bin, env, "daemon", "stop")
	}
	return termErr
}

// ListActive returns the currently tracked sync sessions for stateDir.
func ListActive(stateDir string) []ActiveSync {
	if stateDir == "" {
		return nil
	}
	return loadActiveSyncs(SessionsPath(DataDir(stateDir)))
}

func mutagenEnv(dataDir, sshBinDir string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MUTAGEN_DATA_DIRECTORY=") || strings.HasPrefix(kv, "MUTAGEN_SSH_PATH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "MUTAGEN_DATA_DIRECTORY="+dataDir)
	if sshBinDir != "" {
		env = append(env, "MUTAGEN_SSH_PATH="+sshBinDir)
	}
	return env
}

func runMutagen(ctx context.Context, timeout time.Duration, bin string, env []string, args ...string) error {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, bin, args...)
	cmd.Env = env
	cmd.WaitDelay = mutagenWaitDelay
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &stderr
	if err := cmd.Run(); err != nil && (rctx.Err() != nil || !errors.Is(err, exec.ErrWaitDelay)) {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("mutagen %s: %s", strings.Join(args[:min(2, len(args))], " "), msg)
	}
	return nil
}

func loadActiveSyncs(path string) []ActiveSync {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil
	}
	var list []ActiveSync
	_ = json.Unmarshal(b, &list)
	return list
}

func recordActiveSync(path string, rec ActiveSync) error {
	list := loadActiveSyncs(path)
	out := make([]ActiveSync, 0, len(list)+1)
	for _, item := range list {
		if item.Name != rec.Name {
			out = append(out, item)
		}
	}
	out = append(out, rec)
	return writeJSONAtomic(path, out)
}

func removeActiveSync(path, name string) int {
	list := loadActiveSyncs(path)
	out := make([]ActiveSync, 0, len(list))
	for _, item := range list {
		if item.Name != name {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		_ = os.Remove(path)
		return 0
	}
	_ = writeJSONAtomic(path, out)
	return len(out)
}
