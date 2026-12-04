package engine_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
)

type stallingCopyInProc struct {
	stdoutR *io.PipeReader
	stdoutW *io.PipeWriter
	stdinR  *io.PipeReader
	stdinW  *io.PipeWriter
	killed  chan struct{}
}

func newStallingCopyInProc() *stallingCopyInProc {
	sr, sw := io.Pipe()
	ir, iw := io.Pipe()
	return &stallingCopyInProc{
		stdoutR: sr,
		stdoutW: sw,
		stdinR:  ir,
		stdinW:  iw,
		killed:  make(chan struct{}),
	}
}

func (p *stallingCopyInProc) Stdin() io.WriteCloser { return p.stdinW }
func (p *stallingCopyInProc) Stdout() io.Reader     { return p.stdoutR }
func (p *stallingCopyInProc) Stderr() string        { return "" }
func (p *stallingCopyInProc) Kill() {
	select {
	case <-p.killed:
	default:
		close(p.killed)
		_ = p.stdoutW.Close()
		_ = p.stdinR.Close()
	}
}
func (p *stallingCopyInProc) Wait() error {
	<-p.killed
	return errors.New("killed")
}

type stallingCopyInTransport struct {
	gotDeadline bool
	gotBudget   time.Duration
}

func (t *stallingCopyInTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unexpected Run")
}

func (t *stallingCopyInTransport) ReachHint() string { return "Check the host." }

func (t *stallingCopyInTransport) Start(ctx context.Context, _ string) (client.Proc, error) {
	if dl, ok := ctx.Deadline(); ok {
		t.gotDeadline = true
		t.gotBudget = time.Until(dl)
	}
	return newStallingCopyInProc(), nil
}

type stallingCopyInMachine struct {
	tr client.Transport
}

func (m stallingCopyInMachine) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (m stallingCopyInMachine) Start(context.Context) error   { return nil }
func (m stallingCopyInMachine) Stop(context.Context) error    { return nil }
func (m stallingCopyInMachine) Destroy(context.Context) error { return nil }
func (m stallingCopyInMachine) Transport(context.Context, bool) (client.Transport, error) {
	return m.tr, nil
}

type stallingCopyInProvider struct {
	tr client.Transport
}

func (p stallingCopyInProvider) Name() string { return "fake" }
func (p stallingCopyInProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, errors.New("unexpected Create")
}
func (p stallingCopyInProvider) Open(client.Host) (client.Lifecycle, error) {
	return stallingCopyInMachine(p), nil
}

type noopCopyInApplier struct{}

func (noopCopyInApplier) ApplyCopyIn(context.Context, api.CopyApplyArgs) error { return nil }

func TestEngineResendPendingCopiesUsesStoreAndHonoursTransferDeadline(t *testing.T) {
	cfgDir := t.TempDir()
	stateDir := t.TempDir()
	localFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Configure copy_in ONLY in the isolated Store (not in global DefaultStore).
	st := client.NewStore(client.Roots{
		ConfigDir: cfgDir,
		StateDir:  stateDir,
		CacheDir:  t.TempDir(),
	})
	if err := st.RememberCopyIn("box", "abcd2345", []string{localFile + ":/home/agent/secret.txt"}); err != nil {
		t.Fatal(err)
	}

	tr := &stallingCopyInTransport{}
	eng := engine.New(engine.Deps{
		Store:     st,
		Providers: []provider.Provider{stallingCopyInProvider{tr: tr}},
	})
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "m1"}}
	sess := &client.Session{ID: "abcd2345", Name: "web", CopiesPending: true}

	// Verify warning path when Store has no copy_in records for a different session.
	warn, err := eng.ResendPendingCopies(context.Background(), noopCopyInApplier{}, h, &client.Session{
		ID:            "efgh6789",
		Name:          "other",
		CopiesPending: true,
	})
	if err != nil || !strings.Contains(warn, "pending laptop files from another machine") {
		t.Fatalf("ResendPendingCopies empty specs = (%q, %v), want warning", warn, err)
	}

	// Verify cancellation bounds a stalled staging SFTP handshake and passes a
	// finite transfer deadline from Engine.ResendPendingCopies.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = eng.ResendPendingCopies(ctx, noopCopyInApplier{}, h, sess)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ResendPendingCopies stalled err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("ResendPendingCopies blocked %v past cancellation", elapsed)
	}
	if !tr.gotDeadline {
		t.Fatal("ResendPendingCopies did not pass a bounded context deadline to OpenStageSFTP")
	}

	// Corrupt copy-in.json must fail closed instead of uploading an incomplete
	// config-only set and clearing CopiesPending.
	if err := os.WriteFile(filepath.Join(stateDir, "copy-in.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	hWithCfg := h
	hWithCfg.Sandbox = &client.HostSandbox{CopyIn: []string{localFile + ":/home/agent/cfg.txt"}}
	if _, err := eng.ResendPendingCopies(context.Background(), noopCopyInApplier{}, hWithCfg, sess); err == nil {
		t.Fatal("ResendPendingCopies succeeded with corrupt copy-in.json, want error")
	}

	// Profile- and repo-scoped copy_in and copy_max must be resolved through the
	// shared layer merge ONLY from laptop-recorded copy-in.json metadata, never
	// from host-supplied s.Profile or s.Repo.
	if err := os.Remove(filepath.Join(stateDir, "copy-in.json")); err != nil {
		t.Fatal(err)
	}
	bigFile := filepath.Join(t.TempDir(), "big.txt")
	if err := os.WriteFile(bigFile, []byte(strings.Repeat("x", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgTOML := fmt.Sprintf(`
[sandbox]
copy_max = "64M"

[profiles.dev.sandbox]
copy_in = [%q]
copy_max = "1K"

[repos."github.com/acme/api".sandbox]
copy_in = [%q]
`, bigFile+":/home/agent/from-profile.txt", localFile+":/home/agent/from-repo.txt")
	if err := os.WriteFile(st.SettingsPath(), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Untrusted host-supplied Profile/Repo without a local copy-in record must
	// NEVER select local profile/repo copy_in layers (blocks host-driven file
	// exfiltration across configured profiles/repositories).
	warn, err = eng.ResendPendingCopies(context.Background(), noopCopyInApplier{}, h, &client.Session{
		ID:            "unauth01",
		Name:          "host-spoof-profile",
		Profile:       "dev",
		Repo:          "github.com/acme/api",
		CopiesPending: true,
	})
	if err != nil || !strings.Contains(warn, "pending laptop files from another machine") {
		t.Fatalf("ResendPendingCopies(unauthorised remote profile/repo) = (%q, %v), want warning and no upload", warn, err)
	}

	// Locally recorded Profile copy_in (2 KiB) must be resolved from copy-in.json
	// even if remote s.Profile is absent or tampered, and rejected against the
	// profile's 1 KiB copy_max (not global 64M).
	if err := st.RememberCopyInRecord("box", "efgh6789", client.CopyInRecord{Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	warn, err = eng.ResendPendingCopies(context.Background(), noopCopyInApplier{}, h, &client.Session{
		ID:            "efgh6789",
		Name:          "dev-sess",
		Profile:       "spoofed-other-profile",
		CopiesPending: true,
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("ResendPendingCopies(recorded profile copy_in + copy_max) = (%q, %v), want cp_too_big", warn, err)
	}
	// Locally recorded Repo copy_in must be found and attempt staging upload
	// instead of returning the "another machine" warning.
	if err := st.RememberCopyInRecord("box", "repo1234", client.CopyInRecord{Repo: "github.com/acme/api"}); err != nil {
		t.Fatal(err)
	}
	ctxRepo, cancelRepo := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelRepo()
	warn, err = eng.ResendPendingCopies(ctxRepo, noopCopyInApplier{}, h, &client.Session{
		ID:            "repo1234",
		Name:          "repo-sess",
		CopiesPending: true,
	})
	if warn != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ResendPendingCopies(recorded repo copy_in) = (%q, %v), want empty warn + staging deadline", warn, err)
	}
}

type noopStopper struct{}

func (noopStopper) StopWith(context.Context, client.StopArgs) (*client.StopResult, error) {
	return &client.StopResult{Session: client.Session{ID: "abcd2345", Name: "web"}}, nil
}

func (noopStopper) Stop(context.Context, string) (*client.StopResult, error) {
	return &client.StopResult{Session: client.Session{ID: "abcd2345", Name: "web"}}, nil
}

type noopDeleter struct{}

func (noopDeleter) DeleteNamed(context.Context, string, string) (client.DeleteResult, error) {
	return client.DeleteResult{Deleted: true}, nil
}

func (noopDeleter) Close() {}

func TestEngineBrokenConfigFailsCopyInAndWarnsOnStopAndDelete(t *testing.T) {
	st := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	if err := os.WriteFile(st.SettingsPath(), []byte("[ui\nbroken =\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(engine.Deps{Store: st})
	h := client.Host{Name: "box", SSH: "dev@box"}
	sess := &client.Session{ID: "abcd2345", Name: "web", CopiesPending: true}

	_, err := eng.ResendPendingCopies(context.Background(), noopCopyInApplier{}, h, sess)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "bad_config" {
		t.Fatalf("ResendPendingCopies(broken config) = %#v, want bad_config", err)
	}

	stopRes, err := eng.StopSession(context.Background(), engine.StopSessionRequest{
		Host:   &h,
		Conn:   noopStopper{},
		Target: sess,
	})
	if err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if len(stopRes.Warnings) != 1 || !strings.Contains(stopRes.Warnings[0], "config.toml") {
		t.Fatalf("StopSession warnings = %v, want broken config warning", stopRes.Warnings)
	}

	delRes, err := eng.DeleteSession(context.Background(), engine.DeleteSessionRequest{
		Host:    h,
		Conn:    noopDeleter{},
		Session: *sess,
	})
	if err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if len(delRes.CleanupWarnings) != 1 || !strings.Contains(delRes.CleanupWarnings[0], "config.toml") {
		t.Fatalf("DeleteSession cleanup warnings = %v, want broken config warning", delRes.CleanupWarnings)
	}
}
