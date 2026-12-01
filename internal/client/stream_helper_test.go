package client_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
)

type fakeFailBridgeProc struct {
	stdin     io.WriteCloser
	stdout    io.Reader
	waitDelay time.Duration
	stderrMsg string
	waitErr   error

	mu     sync.Mutex
	stderr string
	killed bool
	done   chan struct{}
}

func newFakeFailBridgeProc(stderrMsg string, waitErr error, waitDelay time.Duration, failStdin bool) *fakeFailBridgeProc {
	p := &fakeFailBridgeProc{
		waitDelay: waitDelay,
		stderrMsg: stderrMsg,
		waitErr:   waitErr,
		done:      make(chan struct{}),
	}
	if failStdin {
		p.stdin = errWriteCloser{err: io.ErrClosedPipe}
	} else {
		p.stdin = nopWriteCloser{}
	}
	p.stdout = bytes.NewReader(nil)
	go func() {
		if p.waitDelay > 0 {
			time.Sleep(p.waitDelay)
		}
		p.mu.Lock()
		if !p.killed {
			p.stderr = p.stderrMsg
		}
		p.mu.Unlock()
		close(p.done)
	}()
	return p
}

func (p *fakeFailBridgeProc) Stdin() io.WriteCloser { return p.stdin }
func (p *fakeFailBridgeProc) Stdout() io.Reader     { return p.stdout }
func (p *fakeFailBridgeProc) Wait() error {
	<-p.done
	return p.waitErr
}
func (p *fakeFailBridgeProc) Kill() {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
}
func (p *fakeFailBridgeProc) Stderr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stderr
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(b []byte) (int, error) { return len(b), nil }
func (nopWriteCloser) Close() error                { return nil }

type errWriteCloser struct{ err error }

func (e errWriteCloser) Write([]byte) (int, error) { return 0, e.err }
func (errWriteCloser) Close() error                { return nil }

type fakeFailBridgeTransport struct {
	stderrMsg string
	waitErr   error
	waitDelay time.Duration
	failStdin bool

	mu         sync.Mutex
	startCalls int
	runCalls   int
	remotes    []string
}

func (f *fakeFailBridgeTransport) Start(_ context.Context, remote string) (client.Proc, error) {
	f.mu.Lock()
	f.startCalls++
	f.remotes = append(f.remotes, remote)
	f.mu.Unlock()
	return newFakeFailBridgeProc(f.stderrMsg, f.waitErr, f.waitDelay, f.failStdin), nil
}

func (f *fakeFailBridgeTransport) Run(_ context.Context, remote string, _ io.Reader) ([]byte, error) {
	f.mu.Lock()
	f.runCalls++
	f.remotes = append(f.remotes, remote)
	f.mu.Unlock()
	return nil, errors.New("Run must not be called from streaming bridge paths")
}

func (f *fakeFailBridgeTransport) ReachHint() string { return "ssh ha (check that this works first)" }

func (f *fakeFailBridgeTransport) counts() (starts, runs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startCalls, f.runCalls
}

type blockingHelloProc struct {
	inW    *io.PipeWriter
	outR   *io.PipeReader
	outW   *io.PipeWriter
	done   chan struct{}
	once   sync.Once
	killed atomic.Bool
}

func newBlockingHelloProc() *blockingHelloProc {
	_, inW := io.Pipe()
	outR, outW := io.Pipe()
	return &blockingHelloProc{
		inW:  inW,
		outR: outR,
		outW: outW,
		done: make(chan struct{}),
	}
}

func (p *blockingHelloProc) Stdin() io.WriteCloser { return nopWriteCloser{} }
func (p *blockingHelloProc) Stdout() io.Reader     { return p.outR }
func (p *blockingHelloProc) Stderr() string        { return "" }
func (p *blockingHelloProc) Wait() error {
	<-p.done
	return nil
}
func (p *blockingHelloProc) Kill() {
	p.killed.Store(true)
	p.once.Do(func() {
		_ = p.outW.Close()
		_ = p.inW.Close()
		close(p.done)
	})
}

type blockingHelloTransport struct {
	proc *blockingHelloProc
}

func (b *blockingHelloTransport) Start(context.Context, string) (client.Proc, error) {
	return b.proc, nil
}
func (b *blockingHelloTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unexpected Run")
}
func (b *blockingHelloTransport) ReachHint() string { return "check host" }

func walledSessionFixture() *client.Session {
	return &client.Session{
		ID:   "abcd2345",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
	}
}

func runAllStreamingOps(ctx context.Context, h client.Host) []struct {
	name string
	err  error
} {
	s := walledSessionFixture()
	var out bytes.Buffer
	return []struct {
		name string
		err  error
	}{
		{
			name: "WatchEvents",
			err:  client.WatchEvents(ctx, h, api.EventsWatchArgs{}, func(api.WatchEvent) error { return nil }),
		},
		{
			name: "WatchSessionLogs",
			err:  client.WatchSessionLogs(ctx, h, api.SessionLogsArgs{ID: s.ID, Follow: true}, func(api.SessionLogEntry) error { return nil }),
		},
		{
			name: "WatchPolicyLog",
			err:  client.WatchPolicyLog(ctx, h, api.PolicyLogArgs{ID: s.ID, Follow: true}, func(api.PolicyLogEntry) error { return nil }),
		},
		{
			name: "OpenSessionSFTP(walled)",
			err: func() error {
				_, closer, err := client.OpenSessionSFTP(ctx, h, s)
				if closer != nil {
					_ = closer.Close()
				}
				return err
			}(),
		},
		{
			name: "RunSessionExec(walled)",
			err: func() error {
				_, err := client.RunSessionExec(ctx, h, s, "true", nil, &out, &out)
				return err
			}(),
		},
		{
			name: "Exec(OpenStreamOp)",
			err: func() error {
				_, err := client.Exec(ctx, h, api.ExecArgs{ID: s.ID, Argv: []string{"true"}}, nil, &out, &out)
				return err
			}(),
		},
	}
}

func TestStreamingBridgeFakeTransportOutdatedAndMissingHelper(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wanted := client.HelperVersion()
	const oldVer = "0.1.2-deadbeef"

	t.Run("outdated helper returns helper_outdated with upgrade hint and never installs", func(t *testing.T) {
		for _, tc := range []struct {
			label     string
			failStdin bool
			delay     time.Duration
		}{
			{label: "eof on hello read", failStdin: false, delay: 0},
			{label: "epipe on hello write", failStdin: true, delay: 0},
			{label: "delayed stderr flush", failStdin: false, delay: 20 * time.Millisecond},
		} {
			t.Run(tc.label, func(t *testing.T) {
				tr := &fakeFailBridgeTransport{
					stderrMsg: "__HELPER_OUTDATED__:" + oldVer + "\n",
					waitDelay: tc.delay,
					failStdin: tc.failStdin,
				}
				h := registerShellHost(t, tr)
				h.Name = "ha"

				results := runAllStreamingOps(ctx, h)
				for _, r := range results {
					var ue *client.UserError
					if !errors.As(r.err, &ue) || ue.Code != "helper_outdated" || ue.Kind != client.KindFailed {
						t.Fatalf("%s: err = %#v, want UserError{Code: helper_outdated, Kind: KindFailed}", r.name, r.err)
					}
					wantMsg := fmt.Sprintf("ha has helper %s, and this client needs %s", oldVer, wanted)
					if ue.Msg != wantMsg {
						t.Fatalf("%s: Msg = %q, want %q", r.name, ue.Msg, wantMsg)
					}
					wantHint := brand.Name + " host upgrade ha"
					if ue.Hint != wantHint {
						t.Fatalf("%s: Hint = %q, want %q", r.name, ue.Hint, wantHint)
					}
					info, ok := client.ParseHelperOutdated(r.err)
					if !ok || info.Host != "ha" || info.Installed != oldVer || info.Wanted != wanted {
						t.Fatalf("%s: ParseHelperOutdated = (%+v, %v)", r.name, info, ok)
					}
				}
				starts, runs := tr.counts()
				if starts != len(results) || runs != 0 {
					t.Fatalf("transport calls = (start=%d, run=%d), want (start=%d, run=0)", starts, runs, len(results))
				}
			})
		}
	})

	t.Run("missing helper returns helper_missing with upgrade hint and never installs", func(t *testing.T) {
		tr := &fakeFailBridgeTransport{
			stderrMsg: "No such file or directory: $HOME/.local/share/" + brand.Name + "/bin/" + wanted + "/" + brand.HostBinary + "\n",
		}
		h := registerShellHost(t, tr)
		h.Name = "empty-ha"

		results := runAllStreamingOps(ctx, h)
		for _, r := range results {
			var ue *client.UserError
			if !errors.As(r.err, &ue) || ue.Code != "helper_missing" || ue.Kind != client.KindFailed {
				t.Fatalf("%s: err = %#v, want UserError{Code: helper_missing, Kind: KindFailed}", r.name, r.err)
			}
			wantHint := brand.Name + " host upgrade empty-ha"
			if ue.Hint != wantHint {
				t.Fatalf("%s: Hint = %q, want %q", r.name, ue.Hint, wantHint)
			}
		}
		_, runs := tr.counts()
		if runs != 0 {
			t.Fatalf("Run called %d times on missing helper, want 0", runs)
		}
	})

	t.Run("digest mismatch and missing hash tool surface digest_mismatch", func(t *testing.T) {
		for _, tc := range []struct {
			label    string
			stderr   string
			hintPart string
		}{
			{label: "mismatch", stderr: "__HELPER_DIGEST_MISMATCH__\n", hintPart: brand.Name + " host upgrade ha"},
			{label: "no tool", stderr: "__HELPER_DIGEST_NO_TOOL__\n", hintPart: "coreutils"},
		} {
			t.Run(tc.label, func(t *testing.T) {
				tr := &fakeFailBridgeTransport{stderrMsg: tc.stderr}
				h := registerShellHost(t, tr)
				h.Name = "ha"
				for _, r := range runAllStreamingOps(ctx, h) {
					var ue *client.UserError
					if !errors.As(r.err, &ue) || ue.Code != "digest_mismatch" || !strings.Contains(ue.Hint, tc.hintPart) {
						t.Fatalf("%s: err = %#v, want digest_mismatch with hint containing %q", r.name, r.err, tc.hintPart)
					}
				}
			})
		}
	})

	t.Run("unreachable host returns unreachable with transport reach hint", func(t *testing.T) {
		tr := &fakeFailBridgeTransport{
			stderrMsg: "ssh: connect to host ha port 22: Connection refused\n",
			waitErr:   fmt.Errorf("%w: exit status 255", client.ErrUnreachable),
		}
		h := registerShellHost(t, tr)
		h.Name = "ha"
		for _, r := range runAllStreamingOps(ctx, h) {
			var ue *client.UserError
			if !errors.As(r.err, &ue) || ue.Code != "unreachable" || ue.Hint != tr.ReachHint() {
				t.Fatalf("%s: err = %#v, want unreachable with hint %q", r.name, r.err, tr.ReachHint())
			}
		}
	})

	t.Run("context cancel aborts blocked hello read without hanging", func(t *testing.T) {
		proc := newBlockingHelloProc()
		h := registerShellHost(t, &blockingHelloTransport{proc: proc})
		h.Name = "hung-ha"
		cctx, ccancel := context.WithCancel(ctx)
		go func() {
			time.Sleep(25 * time.Millisecond)
			ccancel()
		}()
		err := client.WatchEvents(cctx, h, api.EventsWatchArgs{}, func(api.WatchEvent) error { return nil })
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WatchEvents(cancelled) = %v, want context.Canceled", err)
		}
		if !proc.killed.Load() {
			t.Fatal("blocked hello proc was not killed on context cancel")
		}
	})
}

func TestStreamingBridgeShellTransportOutdatedHelperNeverInstalls(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX shell helper checks run on Unix hosts")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	wanted := client.HelperVersion()

	oldHome := t.TempDir()
	const oldVer = "0.1.2-oldbuild"
	_, oldSentinel, oldDigest := writeFakeHelper(t, oldHome, oldVer)
	binDir := filepath.Join(oldHome, ".local", "share", brand.Name, "bin")
	if err := os.Symlink(oldVer, filepath.Join(binDir, "current")); err != nil {
		t.Fatal(err)
	}

	defer client.SetHelperDigests(func() []hostbinaries.HelperDigest {
		return []hostbinaries.HelperDigest{{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: oldDigest}}
	})()

	h := registerShellHost(t, &shellTransport{home: oldHome})
	h.Name = "ha"
	// Even when the host is saved, streaming bridge paths must never install
	// a helper silently.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "cfg"))
	if err := client.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	for _, r := range runAllStreamingOps(ctx, h) {
		var ue *client.UserError
		if !errors.As(r.err, &ue) || ue.Code != "helper_outdated" || ue.Kind != client.KindFailed {
			t.Fatalf("%s: err = %#v, want helper_outdated", r.name, r.err)
		}
		if ue.Hint != brand.Name+" host upgrade ha" {
			t.Fatalf("%s: Hint = %q, want %q", r.name, ue.Hint, brand.Name+" host upgrade ha")
		}
		info, ok := client.ParseHelperOutdated(r.err)
		if !ok || info.Host != "ha" || info.Installed != oldVer || info.Wanted != wanted {
			t.Fatalf("%s: ParseHelperOutdated = (%+v, %v)", r.name, info, ok)
		}
	}
	if _, statErr := os.Stat(oldSentinel); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("older helper executed! stat(%s) = %v", oldSentinel, statErr)
	}
	if _, statErr := os.Stat(filepath.Join(binDir, wanted)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("streaming path installed wanted helper %s! stat = %v", wanted, statErr)
	}

	// Empty home -> helper_missing, untouched.
	emptyHome := t.TempDir()
	hEmpty := registerShellHost(t, &shellTransport{home: emptyHome})
	hEmpty.Name = "nohelper"
	for _, r := range runAllStreamingOps(ctx, hEmpty) {
		var ue *client.UserError
		if !errors.As(r.err, &ue) || ue.Code != "helper_missing" || ue.Hint != brand.Name+" host upgrade nohelper" {
			t.Fatalf("%s on empty home = %#v, want helper_missing", r.name, r.err)
		}
	}
	if _, statErr := os.Stat(filepath.Join(emptyHome, ".local", "share", brand.Name)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("streaming path created helper dir in empty home: %v", statErr)
	}

	// Tampered helper at wanted path -> digest_mismatch and never executed.
	tamperHome := t.TempDir()
	helperPath, tamperSentinel, goodDigest := writeFakeHelper(t, tamperHome, wanted)
	orig, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperPath, append(orig, '\n'), 0o755); err != nil {
		t.Fatal(err)
	}
	defer client.SetHelperDigests(func() []hostbinaries.HelperDigest {
		return []hostbinaries.HelperDigest{{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: goodDigest}}
	})()
	hTamper := registerShellHost(t, &shellTransport{home: tamperHome})
	hTamper.Name = "tampered-ha"
	for _, r := range runAllStreamingOps(ctx, hTamper) {
		var ue *client.UserError
		if !errors.As(r.err, &ue) || ue.Code != "digest_mismatch" {
			t.Fatalf("%s on tampered helper = %#v, want digest_mismatch", r.name, r.err)
		}
	}
	if _, statErr := os.Stat(tamperSentinel); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("tampered helper executed! stat(%s) = %v", tamperSentinel, statErr)
	}
}
