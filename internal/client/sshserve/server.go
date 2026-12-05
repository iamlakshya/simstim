// Package sshserve is the client-side SSH server for `ssh-proxy` (spec 17.7).
// SSH ends in the client on stdio using golang.org/x/crypto/ssh, so editors
// (VS Code, Cursor, Zed), scp, sftp, rsync and plain ssh reach a session
// without any SSH daemon listening in the session or on the host.
package sshserve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	// MaxChannelsPerSecond caps SSH channel opens on one proxy connection (spec 17.7).
	MaxChannelsPerSecond = 20
	// MaxConcurrentChannels caps simultaneously live SSH channels on one proxy connection.
	MaxConcurrentChannels = 64

	maxTermDim = 10000
)

// Test hooks for handshake deadline and concurrency limits.
var (
	handshakeTimeout      = 30 * time.Second
	maxConcurrentChannels = MaxConcurrentChannels
)

// ProhibitedError is returned by Backend.DialPort when a port forward is
// refused by policy (for example a walled session port without a grant), so
// direct-tcpip rejects the channel with ssh.Prohibited rather than
// ssh.ConnectionFailed.
type ProhibitedError struct {
	Msg string
}

func (e *ProhibitedError) Error() string { return e.Msg }

// ExecStream is one running exec command or ephemeral PTY shell on the session.
type ExecStream interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Stderr() io.Reader
	Resize(cols, rows int) error
	Signal(name string) error
	Wait() (int, error)
	Close() error
}

// Backend connects an accepted SSH channel in ssh-proxy to the remote session.
type Backend interface {
	OpenSFTP(ctx context.Context) (io.ReadWriteCloser, error)
	StartExec(ctx context.Context, args api.SSHExecArgs) (ExecStream, error)
	DialPort(ctx context.Context, host string, port uint32) (io.ReadWriteCloser, error)
}

// Serve runs the client-side SSH server over conn using hostKey and backend.
// Every disallowed global request, channel type or channel request receives an
// explicit refusal reply so no SSH client hangs (spec 17.7).
func Serve(ctx context.Context, conn net.Conn, hostKey ssh.Signer, backend Backend) error {
	cfg := &ssh.ServerConfig{
		// Outer SSH or provider transport already authenticated the user.
		NoClientAuth: true,
	}
	cfg.AddHostKey(hostKey)

	sconn, chans, reqs, err := handshakeServer(ctx, conn, cfg)
	if err != nil {
		return err
	}
	if sconn == nil {
		return nil
	}
	defer sconn.Close()

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopConn := context.AfterFunc(cctx, func() { _ = sconn.Close() })
	defer stopConn()

	var wg sync.WaitGroup
	// Refuse every global request (tcpip-forward, streamlocal-forward, etc.)
	// with a reply so `ssh -R` fails immediately instead of hanging.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	limiter := rate.NewLimiter(rate.Limit(MaxChannelsPerSecond), MaxChannelsPerSecond)
	sem := make(chan struct{}, maxConcurrentChannels)
	for newChan := range chans {
		if !limiter.Allow() {
			_ = newChan.Reject(ssh.ResourceShortage, "too many channels opened per second")
			continue
		}
		switch newChan.ChannelType() {
		case "session":
			select {
			case sem <- struct{}{}:
			default:
				_ = newChan.Reject(ssh.ResourceShortage, "too many open channels")
				continue
			}
			ch, chReqs, err := newChan.Accept()
			if err != nil {
				<-sem
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				handleSessionChannel(cctx, ch, chReqs, backend)
			}()
		case "direct-tcpip":
			select {
			case sem <- struct{}{}:
			default:
				_ = newChan.Reject(ssh.ResourceShortage, "too many open channels")
				continue
			}
			wg.Add(1)
			go func(nc ssh.NewChannel) {
				defer wg.Done()
				defer func() { <-sem }()
				handleDirectTCPIP(cctx, nc, backend)
			}(newChan)
		default:
			// Refuses direct-streamlocal@openssh.com and any unknown channel.
			_ = newChan.Reject(ssh.UnknownChannelType, "channel type not allowed")
		}
	}
	cancel()
	_ = sconn.Close()
	wg.Wait()
	return nil
}

func handshakeServer(ctx context.Context, conn net.Conn, cfg *ssh.ServerConfig) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	hsTimeout := handshakeTimeout
	hsCtx, hsCancel := context.WithTimeout(ctx, hsTimeout)
	stopHS := context.AfterFunc(hsCtx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(hsTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	stopped := stopHS()
	hsErr := hsCtx.Err()
	hsCancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, nil, fmt.Errorf("SSH handshake cancelled: %w", ctx.Err())
		}
		if isTimeoutErr(err, hsErr) {
			return nil, nil, nil, fmt.Errorf("SSH handshake timed out: %w", context.DeadlineExceeded)
		}
		if errors.Is(err, io.EOF) {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, fmt.Errorf("SSH handshake failed: %w", err)
	}
	if !stopped {
		_ = sconn.Close()
		if ctx.Err() != nil {
			return nil, nil, nil, fmt.Errorf("SSH handshake cancelled: %w", ctx.Err())
		}
		return nil, nil, nil, fmt.Errorf("SSH handshake timed out: %w", context.DeadlineExceeded)
	}
	_ = conn.SetDeadline(time.Time{})
	return sconn, chans, reqs, nil
}

func isTimeoutErr(err, hsErr error) bool {
	if hsErr != nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func handleDirectTCPIP(ctx context.Context, newChan ssh.NewChannel, backend Backend) {
	var payload struct {
		DestAddr   string
		DestPort   uint32
		OriginAddr string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	if !isLoopback(payload.DestAddr) {
		_ = newChan.Reject(ssh.Prohibited, fmt.Sprintf("forwarding to %s is refused; only loopback (127.0.0.1, ::1, localhost) is allowed", payload.DestAddr))
		return
	}
	if payload.DestPort == 0 || payload.DestPort > 65535 {
		_ = newChan.Reject(ssh.Prohibited, "invalid port")
		return
	}
	remote, err := backend.DialPort(ctx, payload.DestAddr, payload.DestPort)
	if err != nil {
		reason := ssh.ConnectionFailed
		var pe *ProhibitedError
		if errors.As(err, &pe) {
			reason = ssh.Prohibited
		}
		_ = newChan.Reject(reason, err.Error())
		return
	}
	ch, chReqs, err := newChan.Accept()
	if err != nil {
		_ = remote.Close()
		return
	}
	var closeRemoteOnce sync.Once
	closeRemote := func() {
		closeRemoteOnce.Do(func() {
			_ = remote.Close()
		})
	}
	var reqWG sync.WaitGroup
	reqWG.Add(1)
	go func() {
		defer reqWG.Done()
		ssh.DiscardRequests(chReqs)
		closeRemote()
	}()
	stop := context.AfterFunc(ctx, func() {
		closeRemote()
		_ = ch.Close()
	})
	defer func() {
		stop()
		closeRemote()
		_ = ch.Close()
		reqWG.Wait()
	}()
	spliceStreams(ch, remote, nil)
}

func isLoopback(addr string) bool {
	return addr == "127.0.0.1" || addr == "::1" || addr == "localhost"
}
