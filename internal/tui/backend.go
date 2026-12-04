package tui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// Backend is everything the launcher needs from outside: saved hosts,
// SSH, the host helper and attach. The real one wraps package client. Tests
// use a fake, so every screen can be checked without SSH.
type Backend interface {
	// LoadHosts reads the saved hosts. SaveHost and RemoveHost update or
	// remove a single host under its per-host lock and the hosts.toml file
	// lock, never writing back a list loaded earlier. None of them does
	// anything once ctx has ended.
	LoadHosts(ctx context.Context) ([]client.Host, error)
	SaveHost(ctx context.Context, host client.Host) error
	RemoveHost(ctx context.Context, host client.Host) (engine.RemoveHostResult, error)
	DefaultHost() string
	Settings() client.Settings
	// Dial opens a background connection. It never prompts.
	Dial(ctx context.Context, h client.Host) (Conn, error)
	// Probe, Install and HelperSize serve the add-host wizard.
	Probe(ctx context.Context, h client.Host) (client.Platform, error)
	Install(ctx context.Context, h client.Host, p client.Platform) error
	HelperSize(p client.Platform) (int, bool)
	HelperVersion() string
	// SSHConfigHosts lists the Host aliases in the user's SSH config.
	SSHConfigHosts() []string
	// Attach runs a session in this terminal until the user detaches.
	Attach(ctx context.Context, o client.AttachOptions) (client.AttachResult, error)
	// Memory and Remember read and write the launcher's memory: Remember
	// writes the sessions, and RememberLast the session last attached to.
	Memory() memory
	Remember(map[string]client.HostList)
	RememberLast(host, id, name string)
	// Secrets fetches the values of a host's own secrets for a new
	// session. It never prompts.
	Secrets(ctx context.Context, h client.Host) (map[string]api.Secret, error)
	// SessionSecrets fetches the values of the named secrets again, for a
	// resume of a session that started with them. It never prompts.
	SessionSecrets(ctx context.Context, h client.Host, names []string) (map[string]api.Secret, error)
	// SetupAnswers and RememberSetup read and keep the user's answers about
	// repositories' setup scripts on a host. A yes keeps the setup hash of
	// the question that it answers. RememberSetup's warning says that the
	// answers file did not parse, and where it went. A cancelled write
	// keeps the stored answers as they were.
	SetupAnswers(host string) client.SetupAnswers
	RememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error)
	// GrantAnswers and RememberGrants read and keep the user's hash-bound
	// answers to proposed network grants in a repository's .<name>/sandbox.toml.
	GrantAnswers(host string) client.GrantAnswers
	RememberGrants(ctx context.Context, host, repo, hash string, answers map[string]bool) (*client.UserError, error)
	// Local is what the guided setup reads and changes on this computer:
	// where agents can run, SSH keys and config, and making hosts.
	Local() onboard.Local
}

// Conn is one connection to a host. *client.Conn satisfies it.
type Conn interface {
	Sessions(ctx context.Context) ([]client.Session, error)
	NewSession(ctx context.Context, a client.NewArgs) (*client.Session, error)
	Resume(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error)
	Delete(ctx context.Context, id string) (client.DeleteResult, error)
	DeleteNamed(ctx context.Context, id, name string) (client.DeleteResult, error)
	RenameSession(ctx context.Context, id, name string) error
	Doctor(ctx context.Context) (client.HostInfo, error)
	Facts(ctx context.Context) (api.HostFacts, error)
	Peek(ctx context.Context, id string, n int) ([]byte, int, int, error)
	Setup(ctx context.Context) (client.SetupResult, error)
	RoundTrip(ctx context.Context) (time.Duration, error)
	Folders(ctx context.Context, prefix string) (client.FoldersResult, error)
	AgentChecks(ctx context.Context) ([]client.AgentCheck, error)
	Done() <-chan struct{}
	Close()
}

var _ Conn = (*client.Conn)(nil)

// realBackend talks to real hosts through internal/engine and internal/client.
type realBackend struct {
	local  onboard.Local
	engine *engine.Engine
}

func (b realBackend) eng() *engine.Engine {
	if b.engine != nil {
		return b.engine
	}
	return engine.New(engine.Deps{Store: client.DefaultStore()})
}

func (b realBackend) Local() onboard.Local {
	if b.local == nil {
		return onboard.System{}
	}
	return b.local
}

func (b realBackend) LoadHosts(ctx context.Context) ([]client.Host, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.eng().Store().LoadHosts()
}

func (b realBackend) SaveHost(ctx context.Context, h client.Host) error {
	return b.eng().Store().SaveHostLocked(ctx, h, "launcher")
}

func (b realBackend) RemoveHost(ctx context.Context, h client.Host) (engine.RemoveHostResult, error) {
	return b.eng().ForgetHost(ctx, engine.ForgetHostRequest{
		Host: h.Name,
		Op:   "launcher",
	}, nil)
}

func (b realBackend) DefaultHost() string {
	d, _ := b.eng().Store().LoadDefaultHost()
	return d
}
func (b realBackend) Settings() client.Settings {
	s, warn := b.eng().LoadSettingsChecked()
	if warn != "" {
		client.DebugLog().Warn("cannot read config.toml", "warn", warn)
	}
	return s
}
func (b realBackend) LoadSettings() (client.Settings, string) {
	return b.eng().LoadSettingsChecked()
}
func (b realBackend) HelperVersion() string                     { return b.eng().Store().HelperVersion() }
func (b realBackend) Memory() memory                            { return b.eng().Store().LoadSessionCache() }
func (b realBackend) Remember(lists map[string]client.HostList) { b.eng().Store().RememberLists(lists) }
func (b realBackend) RememberLast(host, id, name string) {
	b.eng().Store().RememberLast(host, id, name)
}

func (b realBackend) SetupAnswers(host string) client.SetupAnswers {
	return b.eng().Store().LoadSetupAnswers(host)
}

func (b realBackend) RememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error) {
	return b.eng().Store().RememberSetupContext(ctx, host, repo, run, hash)
}

func (b realBackend) GrantAnswers(host string) client.GrantAnswers {
	return b.eng().Store().LoadGrantAnswers(host)
}

func (b realBackend) RememberGrants(ctx context.Context, host, repo, hash string, answers map[string]bool) (*client.UserError, error) {
	return b.eng().Store().RememberGrantsContext(ctx, host, repo, hash, answers)
}

func (b realBackend) Secrets(ctx context.Context, h client.Host) (map[string]api.Secret, error) {
	s, err := b.eng().Store().LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	names := client.SecretNames(h, nil)
	if err := client.CheckPlainSecretsNotSSHKeys(s, names); err != nil {
		return nil, err
	}
	if err := client.CheckSecretGrant(s, h, names); err != nil {
		return nil, err
	}
	return client.FetchSecrets(ctx, s, names, false)
}

func (b realBackend) SessionSecrets(ctx context.Context, h client.Host, names []string) (map[string]api.Secret, error) {
	s, err := b.eng().Store().LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	if err := client.CheckSecretGrant(s, h, names); err != nil {
		return nil, err
	}
	return client.FetchSecrets(ctx, s, names, false)
}

func (b realBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	// Opening the launcher must not boot every stopped VM or resume every
	// paused sandbox; it says they are stopped instead.
	dctx := client.WithStore(client.WithoutWake(ctx), b.eng().Store())
	c, err := client.Dial(dctx, h, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Probe and Install reach the host the way every connection does: the
// system ssh, or the provider's own transport for a host that a provider
// made. They never prompt. Probe pins an SSH host's key before connecting.
func (b realBackend) Probe(ctx context.Context, h client.Host) (client.Platform, error) {
	_, p, err := b.eng().ProbeHost(ctx, h, client.PinOptions{
		AcceptFirstUse: h.Machine != nil,
		Interactive:    false,
	})
	return p, err
}

// removeUnsavedPin removes a host's pin file if the host is not saved in
// hosts.toml, so cancelling the add-host wizard leaves no stale pin.
func (b realBackend) removeUnsavedPin(name string) {
	b.eng().RemoveUnsavedPin(context.Background(), name)
}

func (b realBackend) Install(ctx context.Context, h client.Host, p client.Platform) error {
	return b.eng().InstallHostHelper(ctx, h, p)
}

type wizardBaselineBackend interface {
	InstallWithBaseline(ctx context.Context, h client.Host, p client.Platform) (client.HostBaseline, bool, string, error)
	CaptureHostBaseline(ctx context.Context, h client.Host) (client.HostBaseline, bool, string)
	SaveHostBaseline(name string, baseline client.HostBaseline) error
}

func (b realBackend) InstallWithBaseline(ctx context.Context, h client.Host, p client.Platform) (client.HostBaseline, bool, string, error) {
	return b.eng().InstallHostHelperWithBaseline(ctx, h, p)
}

func (b realBackend) CaptureHostBaseline(ctx context.Context, h client.Host) (client.HostBaseline, bool, string) {
	return b.eng().CaptureHostBaseline(ctx, h)
}

func (b realBackend) SaveHostBaseline(name string, baseline client.HostBaseline) error {
	return b.eng().SaveHostBaseline(name, baseline)
}

func (b realBackend) HelperSize(p client.Platform) (int, bool) {
	bin, ok := b.eng().Store().HostBinaries().For(p.OS, p.Arch)
	return len(bin), ok
}

func (b realBackend) SSHConfigHosts() []string { return b.eng().Store().SSHConfigHosts() }

// routeResolver is optionally implemented by a Backend to report a host's
// resolved SSH route ("direct", "jump via <alias>", "proxy command" or
// "tailnet") from `ssh -G` without making a network connection (spec 14.13).
type routeResolver interface {
	HostRoute(ctx context.Context, h client.Host) string
}

func (b realBackend) HostRoute(ctx context.Context, h client.Host) string {
	return client.HostRoute(client.WithStore(ctx, b.eng().Store()), h)
}

type repoOriginResolver interface {
	RepoOrigin(ctx context.Context) string
}

func (realBackend) RepoOrigin(ctx context.Context) string {
	origin, err := client.ResolveLaptopRepoOrigin(ctx, nil, ".")
	if err != nil {
		client.DebugLog().Warn("resolve laptop repo origin failed", "err", err)
		return ""
	}
	return origin
}

type savedImageLoader interface {
	LoadSavedImages() (client.SavedImageIndex, error)
}

func (b realBackend) LoadSavedImages() (client.SavedImageIndex, error) {
	return b.eng().Store().LoadSavedImageIndexStrict()
}

func (b realBackend) Attach(ctx context.Context, o client.AttachOptions) (client.AttachResult, error) {
	return client.Attach(client.WithStore(ctx, b.eng().Store()), o)
}

func (b realBackend) EnsureSandboxRuntime(ctx context.Context, h client.Host, c Conn, arch string, probe *api.CapProbe) (api.RuntimeStatus, string, error) {
	cc, _ := unclean(c).(*client.Conn)
	res, err := b.eng().EnsureHostRuntime(ctx, h, cc, engine.EnsureHostRuntimeRequest{
		Arch:        arch,
		Probe:       probe,
		Interactive: false,
	}, nil)
	return res.Status, res.RuntimeLabel, err
}

func (b realBackend) RootApplyCmd(ctx context.Context, h client.Host, script string) (*exec.Cmd, error) {
	return client.RootApplyCommand(client.WithStore(ctx, b.eng().Store()), h, script)
}

func (b realBackend) SaveRootStep(rec client.RootStepRecord) error {
	return b.eng().RecordRootStep(rec)
}

func (b realBackend) WriteRootScript(hostName, script string) (path, sha string, err error) {
	return b.eng().WriteRootStepScript("", hostName, script)
}

func (b realBackend) RefreshSSHMaster(ctx context.Context, h client.Host) {
	b.eng().RefreshSSHMaster(ctx, h)
}

func (b realBackend) ApplyLockdown(ctx context.Context, targets []engine.LockdownTarget) (engine.LockdownResult, error) {
	return b.eng().ApplyLockdown(ctx, targets, true)
}

func (b realBackend) AddPolicyRule(ctx context.Context, layerKind, layerName, action, target string) error {
	res, err := b.eng().AddConfigPolicyRule(ctx, engine.AddConfigPolicyRuleRequest{
		LayerKind: layerKind,
		LayerName: layerName,
		Action:    action,
		Door:      api.DefaultPolicyDoor,
		Target:    target,
	})
	if err != nil {
		return err
	}
	return res.PushErr
}

// connSet tracks every open connection, so quitting closes them all, even
// one whose dial finishes after the screen has gone.
type connSet struct {
	mu        sync.Mutex
	conns     map[Conn]struct{}
	unadopted map[Conn]struct{}
	closed    bool
}

func newConnSet() *connSet {
	return &connSet{
		conns:     map[Conn]struct{}{},
		unadopted: map[Conn]struct{}{},
	}
}

// add records an already-adopted connection c. It closes c and returns false
// after closeAll.
func (s *connSet) add(c Conn) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

// addUnadopted records a freshly dialled connection before Update adopts it.
// If the program stops before Update adopts c, dropUnadopted closes it.
func (s *connSet) addUnadopted(c Conn) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	s.unadopted[c] = struct{}{}
	s.mu.Unlock()
	return true
}

// adopt marks c as owned by Model.hosts. It returns false if c was already
// closed or dropped before Update could adopt it.
func (s *connSet) adopt(c Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if _, ok := s.unadopted[c]; !ok {
		return false
	}
	delete(s.unadopted, c)
	s.conns[c] = struct{}{}
	return true
}

// dropUnadopted closes and forgets every connection that Update never adopted.
func (s *connSet) dropUnadopted() {
	s.mu.Lock()
	if len(s.unadopted) == 0 {
		s.mu.Unlock()
		return
	}
	stale := make([]Conn, 0, len(s.unadopted))
	for c := range s.unadopted {
		stale = append(stale, c)
		delete(s.conns, c)
	}
	clear(s.unadopted)
	s.mu.Unlock()
	for _, c := range stale {
		c.Close()
	}
}

func (s *connSet) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// drop closes c and forgets it.
func (s *connSet) drop(c Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	delete(s.unadopted, c)
	s.mu.Unlock()
	c.Close()
}

// closeAll closes every connection, in parallel, and refuses new ones.
func (s *connSet) closeAll() {
	s.mu.Lock()
	s.closed = true
	all := make([]Conn, 0, len(s.conns))
	for c := range s.conns {
		all = append(all, c)
	}
	clear(s.conns)
	clear(s.unadopted)
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, c := range all {
		wg.Go(c.Close)
	}
	wg.Wait()
}

func asUserError(err error) (*client.UserError, bool) {
	var ue *client.UserError
	if errors.As(err, &ue) {
		return ue, true
	}
	return nil, false
}

// tuiConnAdapter adapts a launcher Conn (including cleanConn wrappers and test
// fakes) to engine.SessionConn and exposes the underlying *client.Conn when
// present.
type tuiConnAdapter struct {
	c Conn
}

func (a tuiConnAdapter) NewSession(ctx context.Context, args client.NewArgs) (*client.Session, error) {
	return a.c.NewSession(ctx, args)
}

func (a tuiConnAdapter) Sessions(ctx context.Context) ([]client.Session, error) {
	return a.c.Sessions(ctx)
}

func (a tuiConnAdapter) DeleteNamed(ctx context.Context, id, name string) (client.DeleteResult, error) {
	return a.c.DeleteNamed(ctx, id, name)
}

func (a tuiConnAdapter) Close() { a.c.Close() }

func (a tuiConnAdapter) RawClientConn() *client.Conn {
	cc, _ := unclean(a.c).(*client.Conn)
	return cc
}

func (m *Model) terminalInfo() engine.Terminal {
	return engine.Terminal{
		Cols:               m.width,
		Rows:               m.height,
		Term:               os.Getenv("TERM"),
		ColorTerm:          os.Getenv("COLORTERM"),
		TermProgram:        os.Getenv("TERM_PROGRAM"),
		TermProgramVersion: os.Getenv("TERM_PROGRAM_VERSION"),
	}
}
