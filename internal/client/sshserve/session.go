package sshserve

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
)

type sessionChannel struct {
	ch      ssh.Channel
	backend Backend
	doneWG  *sync.WaitGroup

	hasPTY  bool
	term    string
	cols    int
	rows    int
	started bool
	mu      sync.Mutex
	proc    ExecStream
	closer  io.Closer
	closed  bool
}

func handleSessionChannel(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, backend Backend) {
	chCtx, chCancel := context.WithCancel(ctx)
	var doneWG sync.WaitGroup
	sc := &sessionChannel{ch: ch, backend: backend, doneWG: &doneWG}
	stopBackend := context.AfterFunc(chCtx, func() {
		sc.closeBackend()
		_ = ch.Close()
	})
	defer func() {
		chCancel()
		stopBackend()
		sc.closeBackend()
		_ = ch.Close()
		doneWG.Wait()
	}()
	for req := range reqs {
		if !sc.handleRequest(chCtx, req) {
			return
		}
	}
}

func (s *sessionChannel) setExec(es ExecStream) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = es.Close()
		return false
	}
	s.proc = es
	s.closer = es
	s.mu.Unlock()
	return true
}

func (s *sessionChannel) setCloser(cl io.Closer) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = cl.Close()
		return false
	}
	s.closer = cl
	s.mu.Unlock()
	return true
}

func (s *sessionChannel) closeBackend() {
	s.mu.Lock()
	s.closed = true
	cl := s.closer
	s.closer = nil
	s.mu.Unlock()
	if cl != nil {
		_ = cl.Close()
	}
}

func (s *sessionChannel) handleRequest(ctx context.Context, req *ssh.Request) bool {
	switch req.Type {
	case "pty-req":
		s.handlePTY(req)
	case "window-change":
		s.handleWindowChange(req)
	case "signal":
		s.handleSignal(req)
	case "shell":
		return s.handleStartExec(ctx, req, "")
	case "exec":
		return s.handleExec(ctx, req)
	case "subsystem":
		return s.handleSubsystem(ctx, req)
	default:
		// Refuses x11-req, auth-agent-req@openssh.com, env (SendEnv), and
		// any unknown request with an explicit false reply.
		reply(req, false)
	}
	return true
}

func clampTermDim(v uint32) int {
	if v > maxTermDim {
		return maxTermDim
	}
	return int(v)
}

func (s *sessionChannel) handlePTY(req *ssh.Request) {
	if s.started {
		reply(req, false)
		return
	}
	var p struct {
		Term   string
		Cols   uint32
		Rows   uint32
		Width  uint32
		Height uint32
		Modes  string
	}
	if err := ssh.Unmarshal(req.Payload, &p); err != nil {
		reply(req, false)
		return
	}
	s.hasPTY, s.term, s.cols, s.rows = true, p.Term, clampTermDim(p.Cols), clampTermDim(p.Rows)
	reply(req, true)
}

func (s *sessionChannel) handleWindowChange(req *ssh.Request) {
	var w struct {
		Cols   uint32
		Rows   uint32
		Width  uint32
		Height uint32
	}
	if err := ssh.Unmarshal(req.Payload, &w); err != nil {
		reply(req, false)
		return
	}
	s.cols, s.rows = clampTermDim(w.Cols), clampTermDim(w.Rows)
	if p := s.currentProc(); p != nil {
		if err := p.Resize(s.cols, s.rows); err != nil {
			reply(req, false)
			return
		}
	}
	reply(req, true)
}

func (s *sessionChannel) handleSignal(req *ssh.Request) {
	var sig struct{ Name string }
	if err := ssh.Unmarshal(req.Payload, &sig); err != nil {
		reply(req, false)
		return
	}
	if p := s.currentProc(); p != nil {
		if err := p.Signal(sig.Name); err != nil {
			reply(req, false)
			return
		}
	}
	reply(req, true)
}

func (s *sessionChannel) handleExec(ctx context.Context, req *ssh.Request) bool {
	if s.started {
		reply(req, false)
		return true
	}
	var e struct{ Command string }
	if err := ssh.Unmarshal(req.Payload, &e); err != nil {
		reply(req, false)
		return true
	}
	return s.handleStartExec(ctx, req, e.Command)
}

func (s *sessionChannel) handleStartExec(ctx context.Context, req *ssh.Request, command string) bool {
	if s.started {
		reply(req, false)
		return true
	}
	es, err := s.backend.StartExec(ctx, api.SSHExecArgs{
		Command: command, PTY: s.hasPTY, Term: s.term, Cols: s.cols, Rows: s.rows,
	})
	if err != nil {
		reply(req, false)
		return false
	}
	if !s.setExec(es) {
		reply(req, false)
		return false
	}
	s.started = true
	reply(req, true)
	s.doneWG.Add(1)
	go func() {
		defer s.doneWG.Done()
		pumpExec(s.ch, es)
	}()
	return true
}

func (s *sessionChannel) handleSubsystem(ctx context.Context, req *ssh.Request) bool {
	if s.started {
		reply(req, false)
		return true
	}
	var sub struct{ Name string }
	if err := ssh.Unmarshal(req.Payload, &sub); err != nil || sub.Name != "sftp" {
		reply(req, false)
		return true
	}
	sftpStream, err := s.backend.OpenSFTP(ctx)
	if err != nil {
		reply(req, false)
		return false
	}
	if !s.setCloser(sftpStream) {
		reply(req, false)
		return false
	}
	s.started = true
	reply(req, true)
	s.doneWG.Add(1)
	go func() {
		defer s.doneWG.Done()
		defer sftpStream.Close()
		defer s.ch.Close()
		spliceStreams(s.ch, sftpStream, func() {
			var status [4]byte
			_, _ = s.ch.SendRequest("exit-status", false, status[:])
		})
	}()
	return true
}

func (s *sessionChannel) currentProc() ExecStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proc
}

func reply(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func pumpExec(ch ssh.Channel, es ExecStream) {
	var stdinWG sync.WaitGroup
	stdinWG.Add(1)
	go func() {
		defer stdinWG.Done()
		_, _ = io.Copy(es.Stdin(), ch)
		_ = es.Stdin().Close()
	}()
	defer func() {
		_ = ch.Close()
		_ = es.Close()
		stdinWG.Wait()
	}()

	var abortOnce sync.Once
	var copyFailed atomic.Bool
	abortOutput := func() {
		copyFailed.Store(true)
		abortOnce.Do(func() {
			if cl, ok := es.Stdout().(io.Closer); ok {
				_ = cl.Close()
			}
			if cl, ok := es.Stderr().(io.Closer); ok {
				_ = cl.Close()
			}
			_ = es.Close()
		})
	}

	var outWG sync.WaitGroup
	outWG.Add(2)
	go func() {
		defer outWG.Done()
		if _, err := io.Copy(ch, es.Stdout()); err != nil {
			abortOutput()
		}
	}()
	go func() {
		defer outWG.Done()
		if _, err := io.Copy(ch.Stderr(), es.Stderr()); err != nil {
			abortOutput()
		}
	}()
	outWG.Wait()

	code, err := es.Wait()
	if err != nil || copyFailed.Load() || code < 0 || code > math.MaxUint32 {
		if code <= 0 || code > math.MaxUint32 {
			code = 255
		}
	}
	var status [4]byte
	binary.BigEndian.PutUint32(status[:], uint32(code))
	_, _ = ch.SendRequest("exit-status", false, status[:])
}

func spliceStreams(ch ssh.Channel, remote io.ReadWriteCloser, onRemoteEOF func()) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, ch)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(ch, remote)
	_ = ch.CloseWrite()
	_ = remote.Close()
	if onRemoteEOF != nil {
		onRemoteEOF()
	}
	_ = ch.Close()
	wg.Wait()
}
