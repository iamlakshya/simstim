package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestPolicyApplyRefusesWhenConfigChangesDuringConfirmation(t *testing.T) {
	lh := newLiveTestHost("box")
	baseLayers := []api.Layer{
		{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "balanced"}, Network: &api.LayerNetwork{Unknown: "deny"}},
	}
	lh.addSandbox(t, "pol23456", "work", baseLayers, 0)
	registerMultiLiveHosts(t, lh)

	if err := os.WriteFile(client.SettingsPath(), []byte("[network]\nallow = [\"api.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	term := hosttest.NewTerminal(t, 90, 20)
	t.Setenv(noInputEnv, "")
	ios := &IOStreams{In: term.TTY, Out: term.TTY, ErrOut: term.TTY}
	root := RootWithIO(ios)
	root.SetArgs([]string{"policy", "apply"})
	runCtx := withIO(withApp(context.Background(), defaultApp()), ios)

	errCh := make(chan error, 1)
	go func() {
		errCh <- root.ExecuteContext(runCtx)
	}()

	term.WaitFor("Send these changes to 1 sandbox?")
	// Modify config.toml while the user is reviewing the confirmation prompt.
	if err := os.WriteFile(client.SettingsPath(), []byte("[network]\nallow = [\"api.example.com\", \"sneaky.example.net\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	term.Type("y\n")

	select {
	case err := <-errCh:
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "policy_changed" || ue.Kind != client.KindRefused {
			t.Fatalf("policy apply after concurrent edit = %v, want policy_changed refused error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for policy apply to return after confirmation")
	}

	lh.mu.Lock()
	ops := lh.replaceOps
	lh.mu.Unlock()
	if ops != 0 {
		t.Fatalf("policy.replace sent %d times despite config.toml changing during confirmation", ops)
	}
}

func TestSecretSetCancelsWhileWaitingOnOpenPipeAndHintEndsWithPeriod(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := client.ReadSecretFromReaderContext(ctx, pr, "API_KEY")
		errCh <- err
	}()
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadSecretFromReaderContext cancelled err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadSecretFromReaderContext hung on open pipe after context cancellation")
	}

	// Verify secret set --no-input on TTY hint ends with a full stop.
	origTTY := secretStdinIsTTY
	t.Cleanup(func() { secretStdinIsTTY = origTTY })
	secretStdinIsTTY = func() bool { return true }
	cmd := secretSetCmd()
	cmd.SetContext(context.Background())
	t.Setenv(noInputEnv, "1")
	_, err := readSecretValue(cmd, "API_KEY")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "needs_input" {
		t.Fatalf("readSecretValue(--no-input, tty) = %v, want needs_input", err)
	}
	if !strings.HasSuffix(ue.Hint, ".") {
		t.Fatalf("needs_input hint = %q, want trailing full stop", ue.Hint)
	}
}

type pruneTestTransport struct {
	*clienttest.Transport
	startFn func(ctx context.Context) (client.Proc, error)
}

func (p *pruneTestTransport) Start(ctx context.Context, _ string) (client.Proc, error) {
	return p.startFn(ctx)
}

func servePruneBridge(ctx context.Context, onPrune func() api.PruneResult) client.Proc {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &testPipeProc{in: inW, out: outR, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer outW.Close()
		defer inR.Close()
		r := bufio.NewReader(inR)
		w := proto.NewWriter(outW)
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.THello {
			return
		}
		_ = w.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "bridge",
			Features: []string{api.FeatureEvents},
		})
		for {
			if ctx.Err() != nil {
				return
			}
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			switch f.Type {
			case proto.TPing:
				_ = w.Write(proto.TPong, nil)
			case proto.TRequest:
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					return
				}
				var res any = map[string]any{}
				if req.Op == api.OpPrune {
					res = onPrune()
				}
				b, _ := json.Marshal(res)
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: b})
			default:
			}
		}
	}()
	return p
}

func TestPruneFansOutInParallelPropagatesCancelAndFailsOnErrors(t *testing.T) {
	// 1. Bounded parallel fan-out: two hosts rendezvous during dial; sequential
	// iteration would time out.
	provPar := "prunepar-" + strings.ReplaceAll(t.Name(), "/", "-")
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	client.RegisterProvider(provPar, func(_ client.Host) (client.Lifecycle, error) {
		tr := &pruneTestTransport{
			Transport: &clienttest.Transport{},
			startFn: func(ctx context.Context) (client.Proc, error) {
				arrived <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return servePruneBridge(ctx, func() api.PruneResult {
					return api.PruneResult{Sessions: []api.PruneSession{}}
				}), nil
			},
		}
		return clienttest.NewMachine(client.MachineRunning, tr), nil
	})

	go func() {
		<-arrived
		<-arrived
		releaseOnce.Do(func() { close(release) })
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hosts := []client.Host{
		{Name: "alpha", Machine: &client.Machine{Provider: provPar, ID: "alpha"}},
		{Name: "beta", Machine: &client.Machine{Provider: provPar, ID: "beta"}},
	}
	rows, err := queryPruneHosts(ctx, hosts, false, api.PruneArgs{DryRun: true})
	if err != nil {
		t.Fatalf("queryPruneHosts parallel err = %v", err)
	}
	if len(rows) != 2 || rows[0].Host != "alpha" || rows[1].Host != "beta" {
		t.Fatalf("queryPruneHosts rows = %+v, want [alpha beta] in order", rows)
	}

	// 2. Context cancellation propagates even when one host already answered.
	provCancel := "prunecancel-" + strings.ReplaceAll(t.Name(), "/", "-")
	cctx, ccancel := context.WithCancel(context.Background())
	firstDone := make(chan struct{})
	var firstOnce sync.Once
	client.RegisterProvider(provCancel, func(h client.Host) (client.Lifecycle, error) {
		tr := &pruneTestTransport{
			Transport: &clienttest.Transport{},
			startFn: func(ctx context.Context) (client.Proc, error) {
				if h.Name == "beta" {
					<-firstDone
					ccancel()
					return nil, context.Canceled
				}
				return servePruneBridge(ctx, func() api.PruneResult {
					firstOnce.Do(func() { close(firstDone) })
					return api.PruneResult{Sessions: []api.PruneSession{}}
				}), nil
			},
		}
		return clienttest.NewMachine(client.MachineRunning, tr), nil
	})

	hosts2 := []client.Host{
		{Name: "alpha", Machine: &client.Machine{Provider: provCancel, ID: "alpha"}},
		{Name: "beta", Machine: &client.Machine{Provider: provCancel, ID: "beta"}},
	}
	if _, err := queryPruneHosts(cctx, hosts2, false, api.PruneArgs{DryRun: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("queryPruneHosts cancelled err = %v, want context.Canceled", err)
	}

	// 3. Partial host error and per-session error both exit non-zero in text and JSON.
	for _, tc := range []struct {
		name    string
		results []pruneHostJSON
	}{
		{
			name: "host_error",
			results: []pruneHostJSON{
				{Host: "alpha", Sessions: []api.PruneSession{}},
				{Host: "beta", Sessions: []api.PruneSession{}, Error: "unreachable"},
			},
		},
		{
			name: "session_error",
			results: []pruneHostJSON{
				{Host: "alpha", Sessions: []api.PruneSession{{ID: "s1", Name: "stuck", Action: "error", Error: "busy"}}},
			},
		},
	} {
		t.Run(tc.name+"_text", func(t *testing.T) {
			var out bytes.Buffer
			cmd := &cobra.Command{}
			attachIO(cmd, &IOStreams{Out: &out, ErrOut: &bytes.Buffer{}})
			cmd.SetContext(context.Background())
			err := outputPruneResult(cmd, tc.results, false, false)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != "prune_failed" {
				t.Fatalf("outputPruneResult text err = %v, want prune_failed", err)
			}
			if out.Len() == 0 {
				t.Fatal("outputPruneResult wrote no table before returning error")
			}
		})
		t.Run(tc.name+"_json", func(t *testing.T) {
			var out bytes.Buffer
			cmd := &cobra.Command{}
			attachIO(cmd, &IOStreams{Out: &out, ErrOut: &bytes.Buffer{}})
			cmd.SetContext(context.Background())
			err := outputPruneResult(cmd, tc.results, false, true)
			var se silentError
			if !errors.As(err, &se) || se.code != 1 {
				t.Fatalf("outputPruneResult json err = %v, want silentError(1)", err)
			}
			checkJSON(t, "prune failure json", out.String(), false)
		})
		t.Run(tc.name+"_nothing_to_prune_json", func(t *testing.T) {
			var out bytes.Buffer
			cmd := &cobra.Command{}
			attachIO(cmd, &IOStreams{Out: &out, ErrOut: &bytes.Buffer{}})
			cmd.SetContext(context.Background())
			err := outputNothingToPrune(cmd, tc.results, true)
			var se silentError
			if !errors.As(err, &se) || se.code != 1 {
				t.Fatalf("outputNothingToPrune json err = %v, want silentError(1)", err)
			}
		})
	}
}

type probeErrReader struct {
	err error
}

func (r probeErrReader) Read([]byte) (int, error) { return 0, r.err }
func (r probeErrReader) Cancel() bool             { return true }

type probeTimeoutReader struct {
	stop     chan struct{}
	stopOnce sync.Once
}

func (r *probeTimeoutReader) Read([]byte) (int, error) {
	<-r.stop
	return 0, io.EOF
}

func (r *probeTimeoutReader) Cancel() bool {
	r.stopOnce.Do(func() { close(r.stop) })
	return true
}

func TestReadUntilDA1PropagatesIOErrorsAndAllowsProbeTimeout(t *testing.T) {
	boom := errors.New("terminal eio")
	if _, err := readUntilDA1(context.Background(), probeErrReader{err: boom}, 100*time.Millisecond); !errors.Is(err, boom) {
		t.Fatalf("readUntilDA1 I/O error = %v, want %v", err, boom)
	}

	// Intentional timeout without DA1 returns nil error when outer ctx is live.
	tr := &probeTimeoutReader{stop: make(chan struct{})}
	if _, err := readUntilDA1(context.Background(), tr, 25*time.Millisecond); err != nil {
		t.Fatalf("readUntilDA1 timeout = %v, want nil", err)
	}

	// Caller cancellation propagates context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tr2 := &probeTimeoutReader{stop: make(chan struct{})}
	if _, err := readUntilDA1(ctx, tr2, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("readUntilDA1 cancelled = %v, want context.Canceled", err)
	}
}
