package engine_test

import (
	"context"
	"errors"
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
}
