package guest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
)

func testSelfSignedCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test-session-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestGuestPreparePauseCancelAndResumeLinkSwap(t *testing.T) {
	var freezes, thaws atomic.Int32
	nextCh := make(chan net.Conn, 2)
	closedCh := make(chan struct{})

	supConn1, guestConn1 := net.Pipe()
	runDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- RunConnWithOptions(guestConn1, runDir, RunOptions{
			SessionMount: "/fake/session",
			FreezeFS: func(string) (any, error) {
				freezes.Add(1)
				return "handle", nil
			},
			ThawFS: func(any) error {
				thaws.Add(1)
				return nil
			},
			AcceptNext: func() (net.Conn, error) {
				select {
				case c := <-nextCh:
					return c, nil
				case <-closedCh:
					return nil, net.ErrClosed
				}
			},
			CloseAccept: func() error {
				select {
				case <-closedCh:
				default:
					close(closedCh)
				}
				return nil
			},
		})
	}()

	sess1 := link.New(supConn1, link.Supervisor, link.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl1, err := sess1.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl1: %v", err)
	}

	// 1. prepare_pause freezes FS and cancel_pause thaws FS cleanly.
	pResp := ctlCallTest(t, ctl1, 1, "prepare_pause", PauseReq{FreezeMaxMS: 30000})
	if !pResp.OK {
		t.Fatalf("prepare_pause failed: %+v", pResp.Error)
	}
	var pr PauseResp
	if err := json.Unmarshal(pResp.Result, &pr); err != nil || !pr.Frozen {
		t.Fatalf("prepare_pause resp = %+v (%v), want Frozen=true", pr, err)
	}
	if freezes.Load() != 1 {
		t.Fatalf("freezes = %d, want 1", freezes.Load())
	}

	cResp := ctlCallTest(t, ctl1, 2, "cancel_pause", map[string]any{})
	if !cResp.OK {
		t.Fatalf("cancel_pause failed: %+v", cResp.Error)
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws after cancel_pause = %d, want 1", thaws.Load())
	}

	// 2. Second prepare_pause allows swapping to a fresh supervisor link without exiting guest init.
	pResp2 := ctlCallTest(t, ctl1, 3, "prepare_pause", PauseReq{FreezeMaxMS: 30000})
	if !pResp2.OK {
		t.Fatalf("second prepare_pause failed: %+v", pResp2.Error)
	}
	if freezes.Load() != 2 {
		t.Fatalf("freezes = %d, want 2", freezes.Load())
	}

	// Close first supervisor connection (simulating old VMM/supervisor shutdown).
	_ = ctl1.Close()
	_ = sess1.Close()
	_ = supConn1.Close()

	select {
	case err := <-done:
		t.Fatalf("guest runner exited while paused: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	// 3. Deliver replacement connection (simulating restored VMM vsock dial).
	supConn2, guestConn2 := net.Pipe()
	nextCh <- guestConn2

	sess2 := link.New(supConn2, link.Supervisor, link.Options{})
	ctl2, err := sess2.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl2 after swap: %v", err)
	}

	fakeCA := testSelfSignedCAPEM(t)
	rResp := ctlCallTest(t, ctl2, 4, "resume", ResumeReq{
		CACertPEM:        fakeCA,
		HostTimeUnixNano: time.Now().UnixNano(),
	})
	if !rResp.OK {
		t.Fatalf("resume failed: %+v", rResp.Error)
	}
	var rr ResumeResp
	if err := json.Unmarshal(rResp.Result, &rr); err != nil {
		t.Fatalf("decode ResumeResp: %v", err)
	}
	if thaws.Load() != 2 {
		t.Fatalf("thaws after resume = %d, want 2", thaws.Load())
	}
	caBytes, err := os.ReadFile(filepath.Join(runDir, "ca.pem"))
	if err != nil || strings.TrimSpace(string(caBytes)) != strings.TrimSpace(fakeCA) {
		t.Fatalf("ca.pem after resume = %q (%v)", string(caBytes), err)
	}

	// 4. Closing second link while NOT paused exits RunConnWithOptions cleanly.
	_ = ctl2.Close()
	_ = sess2.Close()
	_ = supConn2.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunConnWithOptions returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("guest runner did not exit after unpaused link close")
	}
}

func TestGuestResumeReportsCachedHolderStatus(t *testing.T) {
	r := &runner{
		runDir:  t.TempDir(),
		holders: map[string]*managedHolder{},
	}
	r.holders["sess1234"] = &managedHolder{
		id:        "sess1234",
		holderPID: 201,
		agentPID:  202,
		cols:      110,
		rows:      35,
		done:      make(chan struct{}),
	}

	r.forwardHolderEvent(context.Background(), host.GuestEvent{
		Type:       "status",
		Session:    "sess1234",
		State:      api.StateNeedsInput,
		Source:     "hook",
		Reason:     "Approve?",
		FullScreen: true,
	})

	resp, perr := r.handleResume(context.Background(), ResumeReq{})
	if perr != nil {
		t.Fatalf("handleResume returned error: %+v", perr)
	}
	if len(resp.Holders) != 1 {
		t.Fatalf("got %d holders, want 1", len(resp.Holders))
	}
	h := resp.Holders[0]
	if h.Session != "sess1234" || !h.Alive || h.State != api.StateNeedsInput ||
		h.Source != "hook" || h.Reason != "Approve?" || !h.FullScreen {
		t.Fatalf("resumed holder = %+v, want cached status fields preserved", h)
	}
}

func TestHandleResumeReturnsErrorOnThawFailure(t *testing.T) {
	opts := RunOptions{
		SessionMount: "/fake/session",
		FreezeFS:     func(string) (any, error) { return "handle", nil },
		ThawFS:       func(any) error { return errors.New("FITHAW EIO") },
	}
	r := &runner{
		runDir:  t.TempDir(),
		opts:    opts,
		holders: map[string]*managedHolder{},
		freezer: newFSFreezer(opts),
	}
	resp, perr := r.preparePause(PauseReq{FreezeMaxMS: 30000})
	if perr != nil || resp == nil || !resp.Frozen {
		t.Fatalf("preparePause = (%+v, %+v), want Frozen=true", resp, perr)
	}
	_, perr = r.handleResume(context.Background(), ResumeReq{})
	if perr == nil || perr.Code != "resume_failed" || !strings.Contains(perr.Message, "FITHAW EIO") {
		t.Fatalf("handleResume on thaw error = %+v, want resume_failed mentioning FITHAW EIO", perr)
	}

	// Failed FIFREEZE must return an error and must not mark runner paused.
	failOpts := RunOptions{
		SessionMount: "/fake/session",
		FreezeFS:     func(string) (any, error) { return nil, errors.New("FIFREEZE EBUSY") },
	}
	rFail := &runner{
		runDir:       t.TempDir(),
		opts:         failOpts,
		holders:      map[string]*managedHolder{},
		freezer:      newFSFreezer(failOpts),
		shutdownDone: make(chan struct{}),
		stopCh:       make(chan struct{}),
	}
	if resp, perr := rFail.preparePause(PauseReq{FreezeMaxMS: 5000}); perr == nil || resp != nil || !strings.Contains(perr.Message, "FIFREEZE EBUSY") {
		t.Fatalf("preparePause on freeze failure = (%+v, %+v), want freeze error", resp, perr)
	}
	if rFail.paused.Load() {
		t.Fatal("preparePause marked runner paused after freeze error")
	}

	// Once shutdown begins, both preparePause and freeze must be rejected.
	rStop := &runner{
		runDir:       t.TempDir(),
		opts:         opts,
		holders:      map[string]*managedHolder{},
		freezer:      newFSFreezer(opts),
		shutdownDone: make(chan struct{}),
		stopCh:       make(chan struct{}),
	}
	rStop.shutdown(time.Second)
	if resp, perr := rStop.preparePause(PauseReq{FreezeMaxMS: 5000}); perr == nil || resp != nil {
		t.Fatalf("preparePause after shutdown = (%+v, %+v), want error", resp, perr)
	}
	if rStop.paused.Load() {
		t.Fatal("preparePause after shutdown set paused=true")
	}
	if resp, perr := rStop.freezer.freeze(5000, false); perr == nil || resp != nil {
		t.Fatalf("freeze after shutdown = (%+v, %+v), want error", resp, perr)
	}
}

func TestWaitNextConnReturnsWhenAcceptNextFails(t *testing.T) {
	r := &runner{
		opts: RunOptions{
			AcceptNext: func() (net.Conn, error) {
				return nil, errors.New("vsock accept failed")
			},
		},
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}
	done := make(chan bool, 1)
	go func() {
		_, ok := r.waitNextConn(context.Background())
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("waitNextConn returned ok=true after AcceptNext error")
		}
	case <-time.After(1 * time.Second):
		close(r.stopCh)
		t.Fatal("waitNextConn hung after AcceptNext returned error")
	}
}
