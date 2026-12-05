package onboard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
	"github.com/iamlakshya/simstim/internal/provider"
)

type customProvider struct {
	name       string
	id         string
	caps       provider.Capabilities
	place      provider.PlaceInfo
	m          *clienttest.Machine
	destroyErr error
	created    int
	destroyed  []string
}

func (p *customProvider) Name() string                        { return p.name }
func (p *customProvider) Capabilities() provider.Capabilities { return p.caps }
func (p *customProvider) DescribePlace(provider.PlaceProbe) provider.PlaceInfo {
	return p.place
}

func (p *customProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	p.created++
	id := p.id
	if id == "" {
		id = provider.MachineName(req.Name)
	}
	return client.Host{
		Name:    req.Name,
		Machine: &client.Machine{Provider: p.name, ID: id},
	}, nil
}

func (p *customProvider) Open(h client.Host) (client.Lifecycle, error) {
	return &trackingLifecycle{Lifecycle: p.m, id: h.Machine.ID, p: p}, nil
}

type trackingLifecycle struct {
	client.Lifecycle
	id string
	p  *customProvider
}

func (l *trackingLifecycle) Destroy(ctx context.Context) error {
	l.p.destroyed = append(l.p.destroyed, l.id)
	if l.p.destroyErr != nil {
		return l.p.destroyErr
	}
	return l.Lifecycle.Destroy(ctx)
}

func TestCheckCreatePropagatesCorruptHostsFile(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.HostsPath(), []byte("this is = [not valid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &customProvider{name: "custom", m: clienttest.NewMachine(client.MachineMissing, &clienttest.Transport{})}
	if err := CheckCreate(p, provider.Request{Name: "box"}); err == nil {
		t.Fatal("CheckCreate ignored corrupt hosts.toml")
	}
	if _, err := Create(context.Background(), p, provider.Request{Name: "box", Out: io.Discard}); err == nil {
		t.Fatal("Create proceeded despite corrupt hosts.toml")
	}
	if p.created != 0 {
		t.Fatalf("p.Create called %d times despite corrupt hosts.toml, want 0", p.created)
	}
}

func TestCreateDestroysMachineWhenSaveHostFails(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs non-root POSIX directory permissions")
	}

	t.Run("destroys provider-assigned machine on save failure", func(t *testing.T) {
		cfg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", cfg)
		// Create ConfigDir and make it read-only BEFORE Create, wait: CheckCreate
		// calls FindHost (which reads hosts.toml and sees ENOENT -> host_not_found),
		// DeleteRemovalRecord (sees ENOENT -> nil), then SaveHost fails to create
		// the temp file inside read-only ConfigDir!
		if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(client.ConfigDir(), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(client.ConfigDir(), 0o700) })

		p := &customProvider{
			name: "cloud",
			id:   "sb-ephemeral-99",
			caps: provider.Capabilities{NamedCleanup: false, DefaultTrusted: false},
			m:    clienttest.NewMachine(client.MachineRunning, &clienttest.Transport{}),
		}
		_, err := Create(context.Background(), p, provider.Request{Name: "box", Out: io.Discard})
		if err == nil {
			t.Fatal("Create succeeded despite unwritable config dir")
		}
		if !slices.Equal(p.destroyed, []string{"sb-ephemeral-99"}) {
			t.Fatalf("destroyed IDs = %v, want [sb-ephemeral-99]", p.destroyed)
		}
	})

	t.Run("reports machine ID and recovery hint when cleanup destroy also fails", func(t *testing.T) {
		cfg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", cfg)
		if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(client.ConfigDir(), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(client.ConfigDir(), 0o700) })

		p := &customProvider{
			name:       "cloud",
			id:         "sb-stuck-42",
			caps:       provider.Capabilities{NamedCleanup: false},
			m:          clienttest.NewMachine(client.MachineRunning, &clienttest.Transport{}),
			destroyErr: errors.New("API timeout"),
		}
		_, err := Create(context.Background(), p, provider.Request{Name: "box", Out: io.Discard})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "save_host_cleanup_failed" {
			t.Fatalf("err = %#v, want save_host_cleanup_failed UserError", err)
		}
		if !strings.Contains(ue.Msg, "sb-stuck-42") || !strings.Contains(ue.Hint, "sb-stuck-42") {
			t.Fatalf("cleanup failure error lacks machine ID:\nMsg: %s\nHint: %s", ue.Msg, ue.Hint)
		}
	})
}

func TestCustomProviderCapabilitiesAndPlaceWithoutModifyingOnboard(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	tr := &clienttest.Transport{}
	m := clienttest.NewMachine(client.MachineMissing, tr)
	p := &customProvider{
		name: "acme",
		id:   "acme-box",
		caps: provider.Capabilities{NamedCleanup: true, DefaultTrusted: true, DefaultIdleStop: "45m"},
		place: provider.PlaceInfo{
			Title: "An ACME microVM",
			Ready: true,
			Note:  "ready via acme-cli",
		},
		m: m,
	}
	client.RegisterProvider("acme", p.Open)
	t.Cleanup(func() { client.RegisterProvider("acme", nil) })

	// Places picks up the custom provider automatically via provider.PlaceProvider.
	places := Places(Probe{GOOS: "linux", Has: func(string) bool { return true }, Providers: []provider.Provider{p}})
	got, ok := FindPlace(places, "acme")
	if !ok || got.Title != "An ACME microVM" || !got.Ready || got.Note != "ready via acme-cli" {
		t.Fatalf("custom Place = (%+v, %v)", got, ok)
	}

	// Create applies custom provider's DefaultTrusted via provider.CapabilityProvider.
	h, err := Create(context.Background(), p, provider.Request{Name: "mybox", Out: io.Discard})
	if err != nil {
		t.Fatalf("Create custom provider: %v", err)
	}
	if !h.Trusted {
		t.Fatal("Create did not honour custom provider's DefaultTrusted=true")
	}

	// System.SetIdle honours custom provider's DefaultIdleStop ("45m").
	m.SetState(client.MachineRunning)
	sys := System{Providers: []provider.Provider{p}}
	if _, err := sys.SetIdle(context.Background(), h); err != nil {
		t.Fatalf("System.SetIdle: %v", err)
	}
	remotes := tr.Remotes()
	if len(remotes) == 0 || !strings.HasSuffix(remotes[len(remotes)-1], " idle setup 45m") {
		t.Fatalf("System.SetIdle remotes = %q, want suffix ' idle setup 45m'", remotes)
	}

	// Verify hosts.toml actually saved the host cleanly.
	if _, err := os.Stat(filepath.Join(client.ConfigDir(), "hosts.toml")); err != nil {
		t.Fatalf("hosts.toml missing: %v", err)
	}
	if !sys.PowersOffWhenIdle("acme") || sys.PowersOffWhenIdle("unknown") {
		t.Fatal("System.PowersOffWhenIdle did not honour provider capabilities")
	}

	// System.Create must check host existence against the context Store rather
	// than ambient DefaultStore (which already has "mybox" above).
	isoStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	m.SetState(client.MachineMissing)
	isoHost, err := sys.Create(client.WithStore(context.Background(), isoStore), "acme", "mybox", io.Discard)
	if err != nil {
		t.Fatalf("System.Create into isolated store with name existing in DefaultStore: %v", err)
	}
	if isoHost.Name != "mybox" {
		t.Fatalf("isolated host = %+v, want mybox", isoHost)
	}
	if _, err := isoStore.FindHost("mybox"); err != nil {
		t.Fatalf("isolated store missing created host: %v", err)
	}
}

type failSecondOpenProvider struct {
	name  string
	caps  provider.Capabilities
	m     *clienttest.Machine
	opens int
}

func (p *failSecondOpenProvider) Name() string                        { return p.name }
func (p *failSecondOpenProvider) Capabilities() provider.Capabilities { return p.caps }
func (p *failSecondOpenProvider) Create(ctx context.Context, _ provider.Request) (client.Host, error) {
	<-ctx.Done()
	return client.Host{}, ctx.Err()
}
func (p *failSecondOpenProvider) Open(client.Host) (client.Lifecycle, error) {
	p.opens++
	if p.opens >= 2 {
		return nil, errors.New("backend temporarily unavailable")
	}
	return p.m, nil
}

func TestCancelledCreateReportsOpenFailureInsteadOfFalseDeleted(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p := &failSecondOpenProvider{
		name: "acme",
		caps: provider.Capabilities{NamedCleanup: true},
		m:    clienttest.NewMachine(client.MachineMissing, &clienttest.Transport{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	_, err := Create(ctx, p, provider.Request{Name: "box", Out: io.Discard})
	var ue *client.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("err = %v, want UserError", err)
	}
	if strings.Contains(ue.Msg, "was deleted") {
		t.Fatalf("Create falsely claimed deletion when Open failed: %q", ue.Msg)
	}
	if !strings.Contains(ue.Msg, "may be left") || !strings.Contains(ue.Msg, "backend temporarily unavailable") {
		t.Fatalf("unexpected error message: %q", ue.Msg)
	}
}

func TestSSHWorksBoundsHugeStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub ssh")
	}
	bin := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	script := "#!/bin/sh\nawk 'BEGIN { for (i=0; i<4000; i++) printf \"noise-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\n\" }' >&2\necho 'final ssh error line' >&2\nexit 255\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := System{}.SSHWorks(context.Background(), "demo")
	var ue *client.UserError
	if !errors.As(err, &ue) || !strings.Contains(ue.Msg, "final ssh error line") {
		t.Fatalf("SSHWorks err = %v, want tail error line", err)
	}
	// Caller cancellation must surface context.Canceled instead of unreachable.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cerr := (System{}).SSHWorks(cctx, "demo"); !errors.Is(cerr, context.Canceled) {
		t.Fatalf("SSHWorks(cancelled) = %v, want context.Canceled", cerr)
	}
}

func TestAddSSHHostLocksAndWritesAtomicallyWithEnsureInclude(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := System{}

	const writers = 6
	errs := make(chan error, writers+1)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			block := fmt.Sprintf("Host srv-%d\n    HostName 203.0.113.%d\n", idx, 10+idx)
			errs <- s.AddSSHHost(block)
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := sshconfig.EnsureInclude(home)
		errs <- err
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ~/.ssh/config update failed: %v", err)
		}
	}

	raw, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if !strings.Contains(got, sshconfig.IncludeLine()) {
		t.Fatalf("missing Include line after concurrent updates:\n%s", got)
	}
	for i := range writers {
		want := fmt.Sprintf("Host srv-%d", i)
		if !strings.Contains(got, want) {
			t.Errorf("lost %q during concurrent AddSSHHost:\n%s", want, got)
		}
	}
}

func TestFlowChooseSkipsShellViaAgentTableData(t *testing.T) {
	f := NewFlow("box", nil, nil)
	if err := f.Choose("shell,none"); err != nil {
		t.Fatalf("Choose(shell,none) = %v, want nil", err)
	}
	if len(f.Chosen()) != 0 {
		t.Fatalf("Chosen after shell,none = %+v, want empty", f.Chosen())
	}
	var ue *client.UserError
	if err := f.Choose("no-such-agent"); !errors.As(err, &ue) || ue.Code != "agent_not_found" {
		t.Fatalf("Choose(no-such-agent) = %v, want agent_not_found", err)
	}
}
