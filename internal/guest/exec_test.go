//go:build unix

package guest

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
)

func TestExecResolvesRelativeBinaryAndDotPathInReqCwd(t *testing.T) {
	reqDir := t.TempDir()
	scriptPath := filepath.Join(reqDir, "mytool")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ran-from-cwd:ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	runDir := t.TempDir()
	sup, ctl, ctlR, ctlW, cleanup := startTestGuestRunner(t, runDir)
	defer cleanup()
	if ctl == nil {
		t.Fatal("missing ctl stream")
	}

	runOne := func(id string, argv []string, env []string) (int, string, string) {
		t.Helper()
		resp := ctlExecReq(t, ctlR, ctlW, 1, ExecReq{
			ID:        id,
			Argv:      argv,
			Cwd:       reqDir,
			Env:       env,
			TimeoutMS: 5000,
		})
		if !resp.OK {
			t.Fatalf("ctl exec %s failed: %+v", id, resp.Error)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := sup.Open(ctx, link.KindExec, ExecHeader{ID: id})
		if err != nil {
			t.Fatalf("open exec %s: %v", id, err)
		}
		defer st.Close()
		_ = st.CloseWrite()
		var out, errOut bytes.Buffer
		code, err := api.ReadExecStream(st, &out, &errOut)
		if err != nil {
			t.Fatalf("ReadExecStream %s: %v", id, err)
		}
		return code, out.String(), errOut.String()
	}

	// Explicit relative path ./mytool inside req.Cwd.
	code, out, errOut := runOne("rel1", []string{"./mytool"}, nil)
	if code != 0 || strings.TrimSpace(out) != "ran-from-cwd:ok" {
		t.Fatalf("./mytool in req.Cwd = (code=%d, out=%q, err=%q), want exit 0", code, out, errOut)
	}

	// Relative "." entry in PATH must also resolve against req.Cwd.
	code, out, errOut = runOne("rel2", []string{"mytool"}, []string{"PATH=.:/usr/bin:/bin"})
	if code != 0 || strings.TrimSpace(out) != "ran-from-cwd:ok" {
		t.Fatalf("PATH=. mytool in req.Cwd = (code=%d, out=%q, err=%q), want exit 0", code, out, errOut)
	}
}

func TestExecTimeoutUnblocksStalledStreamWrite(t *testing.T) {
	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
		execs:   map[string]*pendingExec{},
	}
	if perr := r.registerExec(ExecReq{
		ID:        "stall1",
		Argv:      []string{"/bin/sh", "-c", "dd if=/dev/zero bs=4096 count=128 2>/dev/null; sleep 30"},
		Cwd:       t.TempDir(),
		TimeoutMS: 100,
	}); perr != nil {
		t.Fatalf("registerExec: %+v", perr)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{Window: 16 << 10})
	supSess := link.New(c2, link.Supervisor, link.Options{Window: 16 << 10})
	defer guestSess.Close()
	defer supSess.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := guestSess.Accept(context.Background())
		if err != nil {
			return
		}
		r.serveExec(context.Background(), st)
	}()

	// Open stream and intentionally never read from it so st.Write blocks
	// once the 16 KiB flow-control window fills.
	st, err := supSess.Open(context.Background(), link.KindExec, ExecHeader{ID: "stall1"})
	if err != nil {
		t.Fatalf("open exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serveCtlExec with 100ms timeout hung when peer stopped reading")
	}

	r.mu.Lock()
	leftover := len(r.managed)
	r.mu.Unlock()
	if leftover != 0 {
		t.Fatalf("leftover managed PIDs after timed-out stalled exec = %d, want 0", leftover)
	}
}

func TestExecBoundedOutputDrainWhenDetachedGrandchildHoldsPipeOpen(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not installed")
	}
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "grandchild.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	r := &runner{
		runDir:  tmp,
		managed: map[int]struct{}{},
		execs:   map[string]*pendingExec{},
	}
	if perr := r.registerExec(ExecReq{
		ID:        "orphan1",
		Argv:      []string{"/bin/sh", "-c", `setsid sh -c 'echo $$ > "$1"; exec sleep 30' _ "$1" & echo direct-out; sleep 30`, "_", pidFile},
		Cwd:       tmp,
		TimeoutMS: 100,
	}); perr != nil {
		t.Fatalf("registerExec: %+v", perr)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{})
	supSess := link.New(c2, link.Supervisor, link.Options{})
	defer guestSess.Close()
	defer supSess.Close()

	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		st, err := guestSess.Accept(t.Context())
		if err != nil {
			return
		}
		r.serveExec(t.Context(), st)
	}()

	st, err := supSess.Open(t.Context(), link.KindExec, ExecHeader{ID: "orphan1"})
	if err != nil {
		t.Fatalf("open exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()

	var out, errOut bytes.Buffer
	code, err := api.ReadExecStream(st, &out, &errOut)
	if err != nil {
		t.Fatalf("ReadExecStream: %v", err)
	}
	if code != 124 {
		t.Fatalf("exit code = %d, want 124 (stdout=%q stderr=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "direct-out") {
		t.Fatalf("stdout = %q, want direct-out", out.String())
	}
	<-execDone

	// stopActiveExecs must return immediately instead of deadlocking on the orphan's pipe.
	r.stopActiveExecs()
}

func TestExecPreservesBufferedOutputForSlowReaderAfterExit(t *testing.T) {
	origGrace := execPostExitDrainGrace
	execPostExitDrainGrace = 25 * time.Millisecond
	t.Cleanup(func() { execPostExitDrainGrace = origGrace })

	// Write 48 KiB (< Linux's 64 KiB pipe buffer, > 16 KiB link window) so the
	// command exits 0 while unread output remains buffered in stdoutPipe behind
	// a slow client reader.
	const totalBytes = 48 << 10
	const sentinel = "TAIL-SENTINEL\n"
	fillLen := totalBytes - len(sentinel)

	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
		execs:   map[string]*pendingExec{},
	}
	if perr := r.registerExec(ExecReq{
		ID: "slow-reader-1",
		Argv: []string{
			"/bin/sh", "-c",
			`head -c ` + strconv.Itoa(fillLen) + ` /dev/zero | tr '\000' 'A'; printf '%s' '` + sentinel + `'`,
		},
		Cwd:       t.TempDir(),
		TimeoutMS: 5000,
	}); perr != nil {
		t.Fatalf("registerExec: %+v", perr)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{Window: 16 << 10})
	supSess := link.New(c2, link.Supervisor, link.Options{Window: 16 << 10})
	defer guestSess.Close()
	defer supSess.Close()

	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		st, err := guestSess.Accept(t.Context())
		if err != nil {
			return
		}
		r.serveExec(t.Context(), st)
	}()

	st, err := supSess.Open(t.Context(), link.KindExec, ExecHeader{ID: "slow-reader-1"})
	if err != nil {
		t.Fatalf("open exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()

	// Reading 1 byte proves the output pump has entered sw.chunk and filled the
	// 16 KiB flow-control window without granting credit yet.
	var one [1]byte
	if _, err := io.ReadFull(st, one[:]); err != nil {
		t.Fatalf("read first output byte: %v", err)
	}
	// Wait until the direct child is reaped, then hold back reading well past
	// execPostExitDrainGrace while unread bytes remain in stdoutPipe.
	for {
		r.mu.Lock()
		n := len(r.managed)
		r.mu.Unlock()
		if n == 0 {
			break
		}
		<-time.After(time.Millisecond)
	}
	<-time.After(4 * execPostExitDrainGrace)

	var out, errOut bytes.Buffer
	code, err := api.ReadExecStream(io.MultiReader(bytes.NewReader(one[:]), st), &out, &errOut)
	if err != nil {
		t.Fatalf("ReadExecStream: %v", err)
	}
	<-execDone
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	if out.Len() != totalBytes {
		t.Fatalf("stdout len = %d, want %d (truncated output reported exit 0)", out.Len(), totalBytes)
	}
	if !strings.HasSuffix(out.String(), sentinel) {
		t.Fatalf("stdout missing trailing sentinel %q", sentinel)
	}

	// Also verify buffered output is preserved before timing out a silent
	// detached grandchild holding stdout open behind a slow reader.
	if _, err := exec.LookPath("setsid"); err != nil {
		return
	}
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "slow-grandchild.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	if perr := r.registerExec(ExecReq{
		ID: "slow-reader-orphan",
		Argv: []string{
			"/bin/sh", "-c",
			`setsid sh -c 'echo $$ > "$1"; exec sleep 30' _ "$1" & head -c ` + strconv.Itoa(fillLen) + ` /dev/zero | tr '\000' 'B'; printf '%s' '` + sentinel + `'`,
			"_", pidFile,
		},
		Cwd:       tmp,
		TimeoutMS: 5000,
	}); perr != nil {
		t.Fatalf("registerExec orphan: %+v", perr)
	}
	execDone2 := make(chan struct{})
	go func() {
		defer close(execDone2)
		st2, err := guestSess.Accept(t.Context())
		if err != nil {
			return
		}
		r.serveExec(t.Context(), st2)
	}()
	st2, err := supSess.Open(t.Context(), link.KindExec, ExecHeader{ID: "slow-reader-orphan"})
	if err != nil {
		t.Fatalf("open exec stream 2: %v", err)
	}
	defer st2.Close()
	_ = st2.CloseWrite()

	if _, err := io.ReadFull(st2, one[:]); err != nil {
		t.Fatalf("read first output byte 2: %v", err)
	}
	for {
		r.mu.Lock()
		n := len(r.managed)
		r.mu.Unlock()
		if n == 0 {
			break
		}
		<-time.After(time.Millisecond)
	}
	<-time.After(4 * execPostExitDrainGrace)

	out.Reset()
	errOut.Reset()
	code, err = api.ReadExecStream(io.MultiReader(bytes.NewReader(one[:]), st2), &out, &errOut)
	if err != nil {
		t.Fatalf("ReadExecStream 2: %v", err)
	}
	<-execDone2
	if code != 0 {
		t.Fatalf("orphan slow-reader exit code = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	if out.Len() != totalBytes {
		t.Fatalf("orphan slow-reader stdout len = %d, want %d", out.Len(), totalBytes)
	}
	if !strings.HasSuffix(out.String(), sentinel) {
		t.Fatalf("orphan slow-reader stdout missing sentinel %q", sentinel)
	}
}
