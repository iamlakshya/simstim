package clienttest

import (
	"context"
	"errors"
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
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestWriteScriptRemovesTempSource(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fake-bin")
	WriteScript(t, p, "#!/bin/sh\necho ok\n")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("script missing at %s: %v", p, err)
	}
	if _, err := os.Stat(p + ".src"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary %s.src was left behind: %v", p, err)
	}
}

func TestTransportStartCancelsOnContextDone(t *testing.T) {
	tr := &Transport{}
	ctx, cancel := context.WithCancel(context.Background())
	p, err := tr.Start(ctx, "bridge")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	cancel()
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Wait = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		p.Kill()
		t.Fatal("Transport.Start did not kill fake bridge when ctx cancelled")
	}

	if _, err := tr.Start(ctx, "bridge"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start with cancelled ctx = %v, want context.Canceled", err)
	}
}

type failReadProc struct {
	inW    *io.PipeWriter
	inR    *io.PipeReader
	killed atomic.Bool
	waited atomic.Bool
}

func (p *failReadProc) Stdin() io.WriteCloser { return p.inW }
func (p *failReadProc) Stdout() io.Reader     { return errReader{} }
func (p *failReadProc) Stderr() string        { return "" }
func (p *failReadProc) Kill() {
	p.killed.Store(true)
	_ = p.inR.Close()
	_ = p.inW.Close()
}
func (p *failReadProc) Wait() error {
	p.waited.Store(true)
	return nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

type failReadTransport struct{ proc *failReadProc }

func (f *failReadTransport) ReachHint() string { return "test" }
func (f *failReadTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, nil
}
func (f *failReadTransport) Start(context.Context, string) (client.Proc, error) {
	return f.proc, nil
}

type captureTB struct {
	testing.TB
	failed atomic.Bool
}

func (c *captureTB) Helper() {}
func (c *captureTB) Fatal(...any) {
	c.failed.Store(true)
	runtime.Goexit()
}
func (c *captureTB) Fatalf(string, ...any) {
	c.failed.Store(true)
	runtime.Goexit()
}

func TestRoundTripCleansUpOnEarlyFailure(t *testing.T) {
	inR, inW := io.Pipe()
	proc := &failReadProc{inR: inR, inW: inW}
	tb := &captureTB{TB: t}

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		roundTrip(tb, &failReadTransport{proc: proc})
	}()

	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		proc.Kill()
		t.Fatal("roundTrip did not finish cleanup on early stdout failure")
	}
	if !tb.failed.Load() {
		t.Fatal("roundTrip did not fail on stdout read error")
	}
	if !proc.killed.Load() || !proc.waited.Load() {
		t.Fatalf("cleanup missed Kill/Wait: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
	}
}

func TestTransportRunPropagatesStdinError(t *testing.T) {
	tr := &Transport{}
	out, err := tr.Run(context.Background(), "echo __INSTALLED__", errReader{})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Run with failing stdin = (%q, %v), want error containing boom", out, err)
	}
}

func TestTransportSetAnswerConcurrentSafe(t *testing.T) {
	tr := &Transport{}
	tr.OnNew = func(a api.NewArgs) {
		tr.SetAnswer(api.OpNew, api.SessionInfo{ID: a.Name, Name: a.Name})
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for range 25 {
				req := proto.Request{ID: uint64(idx), Op: api.OpNew, Args: []byte(`{"name":"s"}`)}
				resp := tr.answer(req)
				if !resp.OK {
					t.Errorf("answer failed: %+v", resp)
				}
				tr.DeleteAnswer(api.OpNew)
			}
		}(i)
	}
	wg.Wait()
}
