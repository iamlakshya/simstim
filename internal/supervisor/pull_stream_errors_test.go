package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
)

type failingPullWriter struct {
	err error
}

func (f failingPullWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestWritePullBundleErrPropagatesWriteError(t *testing.T) {
	want := errors.New("broken pipe")
	err := writePullBundleErr(failingPullWriter{err: want}, host.UserError("timeout", "timed out", "Try again."))
	if !errors.Is(err, want) {
		t.Fatalf("writePullBundleErr err = %v, want wrapping %v", err, want)
	}
}

func TestStreamBundleFromLinkPropagatesFailHeaderWriteError(t *testing.T) {
	supConn, guestConn := net.Pipe()
	supSess := link.New(supConn, link.Supervisor, link.Options{})
	guestSess := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	})
	_ = supSess.Close()

	want := errors.New("broken client pipe")
	m := &host.Manifest{ID: "perr0001", Cwd: "/work/repo"}
	res, err := streamBundleFromLink(context.Background(), supSess, m, m.ID, api.PullBundleArgs{}, failingPullWriter{err: want})
	if !errors.Is(err, want) {
		t.Fatalf("streamBundleFromLink err = %v, want wrapping %v", err, want)
	}
	if res.ErrCode != "session_gone" {
		t.Fatalf("res.ErrCode = %q, want session_gone", res.ErrCode)
	}
}

func TestStreamBundleFromLinkTimeoutDeliversHeaderOnDeadlinedConn(t *testing.T) {
	for i := range 10 {
		supConn, guestConn := net.Pipe()
		supSess := link.New(supConn, link.Supervisor, link.Options{})
		guestSess := link.New(guestConn, link.Guest, link.Options{})

		accepted := make(chan *link.Stream, 1)
		go func() {
			st, err := guestSess.Accept(context.Background())
			if err == nil {
				accepted <- st
			}
		}()

		clientOut, srvOut := net.Pipe()
		readDone := make(chan []byte, 1)
		go func() {
			defer clientOut.Close()
			line, _ := bufio.NewReader(clientOut).ReadBytes('\n')
			readDone <- line
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		m := &host.Manifest{ID: "pdl30001", Cwd: "/work/repo"}
		res, err := streamBundleFromLink(ctx, supSess, m, m.ID, api.PullBundleArgs{}, srvOut)
		cancel()
		_ = srvOut.Close()
		_ = supSess.Close()
		_ = guestSess.Close()
		select {
		case st := <-accepted:
			_ = st.Close()
		case <-time.After(time.Second):
		}

		if err != nil {
			t.Fatalf("iter %d: streamBundleFromLink transport err = %v, want nil", i, err)
		}
		if res.ErrCode != "timeout" {
			t.Fatalf("iter %d: res.ErrCode = %q, want timeout", i, res.ErrCode)
		}
		line := <-readDone
		var hdr api.PullBundleHeader
		if uerr := json.Unmarshal(line, &hdr); uerr != nil {
			t.Fatalf("iter %d: unmarshal timeout header %q: %v", i, string(line), uerr)
		}
		if hdr.Error == nil || hdr.Error.Code != "timeout" {
			t.Fatalf("iter %d: delivered header error = %+v, want code=timeout", i, hdr.Error)
		}
	}
}

// Keep io import referenced cleanly if needed.
var _ io.Writer = failingPullWriter{}
