package tui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/helpers"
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
func (b realBackend) Settings() client.Settings { return b.eng().Store().LoadSettings() }
func (b realBackend) LoadSettings() (client.Settings, string) {
	return b.eng().Store().LoadSettingsChecked()
}
func (realBackend) HelperVersion() string                     { return client.HelperVersion() }
func (realBackend) Memory() memory                            { return loadMemory() }
func (realBackend) Remember(lists map[string]client.HostList) { client.RememberLists(lists) }
func (realBackend) RememberLast(host, id, name string)        { RememberLast(host, id, name) }

func (realBackend) SetupAnswers(host string) client.SetupAnswers {
	return client.LoadSetupAnswers(host)
}

func (realBackend) RememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error) {
	return client.RememberSetupContext(ctx, host, repo, run, hash)
}

func (realBackend) GrantAnswers(host string) client.GrantAnswers {
	return client.LoadGrantAnswers(host)
}

func (realBackend) RememberGrants(ctx context.Context, host, repo, hash string, answers map[string]bool) (*client.UserError, error) {
	return client.RememberGrantsContext(ctx, host, repo, hash, answers)
}

func (realBackend) Secrets(ctx context.Context, h client.Host) (map[string]api.Secret, error) {
	s := client.LoadSettings()
	names := client.SecretNames(h, nil)
	if err := client.CheckPlainSecretsNotSSHKeys(s, names); err != nil {
		return nil, err
	}
	if err := client.CheckSecretGrant(s, h, names); err != nil {
		return nil, err
	}
	return client.FetchSecrets(ctx, s, names, false)
}

func (realBackend) SessionSecrets(ctx context.Context, h client.Host, names []string) (map[string]api.Secret, error) {
	s := client.LoadSettings()
	if err := client.CheckSecretGrant(s, h, names); err != nil {
		return nil, err
	}
	return client.FetchSecrets(ctx, s, names, false)
}

func (realBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	// Opening the launcher must not boot every stopped VM or resume every
	// paused sandbox; it says they are stopped instead.
	c, err := client.Dial(client.WithoutWake(ctx), h, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Probe and Install reach the host the way every connection does: the
// system ssh, or the provider's own transport for a host that a provider
// made. They never prompt. Probe pins an SSH host's key before connecting.
func (realBackend) Probe(ctx context.Context, h client.Host) (client.Platform, error) {
	if h.SSH != "" && (h.Machine == nil || h.Machine.Provider == "lima") {
		if _, err := client.PinHostKey(ctx, h, client.PinOptions{
			AcceptFirstUse: h.Machine != nil,
			Interactive:    false,
		}); err != nil {
			return client.Platform{}, err
		}
	}
	t, err := client.HostTransport(ctx, h, false)
	if err != nil {
		return client.Platform{}, err
	}
	return client.Probe(ctx, t)
}

// removeUnsavedPin removes a host's pin file if the host is not saved in
// hosts.toml, so cancelling the add-host wizard leaves no stale pin.
func (realBackend) removeUnsavedPin(name string) {
	if name == "" {
		return
	}
	if _, err := client.FindHost(name); err != nil {
		_ = client.RemovePin(context.Background(), name)
	}
}

func (realBackend) Install(ctx context.Context, h client.Host, p client.Platform) error {
	t, err := client.HostTransport(ctx, h, false)
	if err != nil {
		return err
	}
	return client.Install(ctx, t, p)
}

func (realBackend) HelperSize(p client.Platform) (int, bool) {
	b, ok := helpers.For(p.OS, p.Arch)
	return len(b), ok
}

func (realBackend) SSHConfigHosts() []string { return client.SSHConfigHosts() }

// routeResolver is optionally implemented by a Backend to report a host's
// resolved SSH route ("direct", "jump via <alias>", "proxy command" or
// "tailnet") from `ssh -G` without making a network connection (spec 14.13).
type routeResolver interface {
	HostRoute(ctx context.Context, h client.Host) string
}

func (realBackend) HostRoute(ctx context.Context, h client.Host) string {
	return client.HostRoute(ctx, h)
}

type repoOriginResolver interface {
	RepoOrigin(ctx context.Context) string
}

func (realBackend) RepoOrigin(ctx context.Context) string {
	return client.ResolveLaptopRepoOrigin(ctx, nil, ".")
}

func (realBackend) Attach(ctx context.Context, o client.AttachOptions) (client.AttachResult, error) {
	return client.Attach(ctx, o)
}

func (realBackend) EnsureSandboxRuntime(ctx context.Context, h client.Host, c Conn, arch string, probe *api.CapProbe) (api.RuntimeStatus, string, error) {
	manifest := client.DefaultRuntimeManifest()
	rtStatus := client.RuntimeStatusFromManifest(manifest, arch)
	cc, ok := unclean(c).(*client.Conn)
	if !ok || !cc.HasFeature("runtime") || len(manifest.ItemsForArch(arch)) == 0 {
		return rtStatus, strings.TrimSpace(manifest.Runtime), nil
	}
	t, err := client.HostTransport(ctx, h, false)
	if err != nil {
		return rtStatus, strings.TrimSpace(manifest.Runtime), err
	}
	res, err := client.EnsureRuntime(ctx, cc, client.EnsureRuntimeOptions{
		Manifest:    manifest,
		Arch:        arch,
		Probe:       probe,
		Transport:   t,
		Interactive: false,
	})
	if err != nil {
		return rtStatus, strings.TrimSpace(manifest.Runtime), err
	}
	if len(res.Installed) > 0 && probe != nil {
		if refreshed, perr := cc.CapProbe(ctx, ""); perr == nil {
			*probe = refreshed
		}
	}
	return rtStatus, strings.TrimSpace(manifest.Runtime), nil
}

func (realBackend) RootApplyCmd(ctx context.Context, h client.Host, script string) (*exec.Cmd, error) {
	return client.RootApplyCommand(ctx, h, script)
}

func (realBackend) SaveRootStep(rec client.RootStepRecord) error {
	return client.RecordRootSteps(rec)
}

func (realBackend) WriteRootScript(hostName, script string) (path, sha string, err error) {
	dir, err := os.Getwd()
	if err != nil {
		dir = os.TempDir()
	}
	return client.WriteRootStepScript(dir, hostName, script)
}

func (realBackend) RefreshSSHMaster(ctx context.Context, h client.Host) {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return
	}
	(&client.SSH{Host: h}).StopMaster(ctx)
}

// connSet tracks every open connection, so quitting closes them all, even
// one whose dial finishes after the screen has gone.
type connSet struct {
	mu        sync.Mutex
	conns     map[Conn]struct{}
	unadopted map[Conn]struct{}
	dropped   map[Conn]struct{}
	closed    bool
}

func newConnSet() *connSet {
	return &connSet{
		conns:     map[Conn]struct{}{},
		unadopted: map[Conn]struct{}{},
		dropped:   map[Conn]struct{}{},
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
	if _, wasDropped := s.dropped[c]; wasDropped {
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
		s.dropped[c] = struct{}{}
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
