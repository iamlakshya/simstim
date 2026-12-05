package client

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// OpenSSHPresence opens a lightweight "ssh.open" bridge stream for a walled
// session so the supervisor records ssh_open in audit.jsonl, keeps idle_stop
// aware of the editor, and marks the session row with "ssh" until Close is
// called or the proxy process exits (spec 17.7).
func OpenSSHPresence(ctx context.Context, t Transport, h Host, sessionID string) (io.Closer, error) {
	bs, err := startBridgeOp(ctx, t, h, api.OpSSHOpen, api.SessionStreamArgs{ID: sessionID})
	if err != nil {
		return nil, err
	}
	proc, br := bs.proc, bs.br
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, br)
		_ = proc.Wait()
	}()
	var (
		kaCancel context.CancelFunc
		kaDone   chan struct{}
	)
	if bs.keepAlive > 0 {
		var kaCtx context.Context
		kaCtx, kaCancel = context.WithCancel(context.WithoutCancel(ctx))
		kaDone = make(chan struct{})
		go func() {
			defer close(kaDone)
			ticker := time.NewTicker(bs.keepAlive)
			defer ticker.Stop()
			ping := []byte{1, 0, 0, 0, byte(proto.TPing)}
			for {
				select {
				case <-kaCtx.Done():
					return
				case <-done:
					return
				case <-ticker.C:
					if _, werr := proc.Stdin().Write(ping); werr != nil {
						return
					}
				}
			}
		}()
	}
	var once sync.Once
	return closeFunc(func() error {
		once.Do(func() {
			closePresenceBridge(proc, bs.cancelLife, kaCancel, done, kaDone, 2*time.Second)
		})
		return nil
	}), nil
}

func closeProcStdin(proc Proc) {
	if proc == nil || proc.Stdin() == nil {
		return
	}
	if d, ok := proc.Stdin().(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now())
	}
	_ = proc.Stdin().Close()
}

func closePresenceBridge(proc Proc, cancelLife, kaCancel context.CancelFunc, done, kaDone <-chan struct{}, timeout time.Duration) {
	if kaCancel != nil {
		kaCancel()
	}
	if cancelLife != nil {
		cancelLife()
	}
	closeProcStdin(proc)
	waitAll := make(chan struct{})
	go func() {
		defer close(waitAll)
		<-done
		if kaDone != nil {
			<-kaDone
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waitAll:
	case <-timer.C:
		proc.Kill()
		<-waitAll
	}
}
