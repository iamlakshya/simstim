package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestReadSecretsRejectedPeerCannotExtendDeadlineWithPings(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sup := &Supervisor{
		id:                   "secp2345",
		peerCheck:            true, // net.Pipe is not a UnixConn -> fullPeer returns false
		helloTimeoutOverride: 200 * time.Millisecond,
		log:                  slog.New(slog.DiscardHandler),
	}

	dl := time.Now().Add(80 * time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, err := sup.readSecrets(c1, []string{"API_KEY"}, dl)
		done <- err
	}()

	w := proto.NewWriter(c2)
	r := bufio.NewReader(c2)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read server hello: f=%+v err=%v", f, err)
	}
	// Send TPing: readSecrets must immediately refuse without extending deadline.
	_ = w.Write(proto.TPing, []byte("keepalive"))

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("readSecrets accepted rejected peer")
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("readSecrets stayed inside limited loop past secrets deadline")
	}
}

func TestServeLimitedCapsPingsAndSeparateConcurrencyBudget(t *testing.T) {
	t.Run("ping_loop_bounded_by_cap_and_single_deadline", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		sup := &Supervisor{
			id:                   "limp2345",
			peerCheck:            true,
			helloTimeoutOverride: 500 * time.Millisecond,
			log:                  slog.New(slog.DiscardHandler),
			conns:                map[net.Conn]struct{}{},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			sup.serveSessionConn(sup.id, c1)
		}()

		w := proto.NewWriter(c2)
		r := bufio.NewReader(c2)
		if err := w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
		}); err != nil {
			t.Fatal(err)
		}
		if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
			t.Fatalf("read hello: %v", err)
		}

		// Exceeding maxLimitedPings must close the connection well before helloTimeout.
		for range maxLimitedPings + 2 {
			if err := w.Write(proto.TPing, []byte("x")); err != nil {
				break
			}
			if _, err := proto.Read(r); err != nil {
				break
			}
		}

		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("serveLimited did not close connection after exceeding maxLimitedPings")
		}
	})

	t.Run("limited_peers_cannot_starve_trusted_slots", func(t *testing.T) {
		sup := &Supervisor{
			id:                   "limc2345",
			peerCheck:            true,
			maxConnsOverride:     4,
			maxLimitedOverride:   1,
			helloTimeoutOverride: 300 * time.Millisecond,
			log:                  slog.New(slog.DiscardHandler),
			conns:                map[net.Conn]struct{}{},
		}

		// First limited peer holds the sole limited slot.
		a1, a2 := net.Pipe()
		defer a1.Close()
		defer a2.Close()
		aDone := make(chan struct{})
		go func() {
			defer close(aDone)
			sup.serveSessionConn(sup.id, a1)
		}()
		aw := proto.NewWriter(a2)
		ar := bufio.NewReader(a2)
		_ = aw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"})
		if f, err := proto.Read(ar); err != nil || f.Type != proto.THello {
			t.Fatalf("first limited peer hello failed: %v", err)
		}

		// Second limited peer must be dropped immediately instead of taking another slot.
		b1, b2 := net.Pipe()
		defer b1.Close()
		defer b2.Close()
		bDone := make(chan struct{})
		go func() {
			defer close(bDone)
			sup.serveSessionConn(sup.id, b1)
		}()
		bw := proto.NewWriter(b2)
		_ = bw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"})

		select {
		case <-bDone:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("excess limited peer was not rejected immediately")
		}
		_ = a2.Close()
		<-aDone
	})
}

func TestServeSessionConnIdlePostHelloReleasesSlot(t *testing.T) {
	sup := &Supervisor{
		id:                   "idle2345",
		peerCheck:            false,
		maxConnsOverride:     1,
		helloTimeoutOverride: 200 * time.Millisecond,
		idleTimeoutOverride:  50 * time.Millisecond,
		writeTimeoutOverride: 100 * time.Millisecond,
		log:                  slog.New(slog.DiscardHandler),
		conns:                map[net.Conn]struct{}{},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if !sup.trackConn(c1) {
		t.Fatal("trackConn failed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sup.wg.Done()
		defer sup.untrackConn(c1)
		sup.serveSessionConn(sup.id, c1)
	}()

	w := proto.NewWriter(c2)
	r := bufio.NewReader(c2)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read hello: %v", err)
	}

	// Sit completely idle after hello; connection must close after idleTimeoutOverride.
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("idle post-hello connection held slot indefinitely")
	}

	// Slot is now free for a subsequent client.
	n1, n2 := net.Pipe()
	defer n1.Close()
	defer n2.Close()
	if !sup.trackConn(n1) {
		t.Fatal("slot not released after idle connection expired")
	}
	sup.untrackConn(n1)
	sup.wg.Done()
}

func TestSecretsBeforeStartReportsExposedAndClassifierOnlyOnArmError(t *testing.T) {
	t.Run("exposed_and_bound_both_reported_when_egress_missing", func(t *testing.T) {
		sup := &Supervisor{
			id:  "sba12345",
			log: slog.New(slog.DiscardHandler),
			m: &host.Manifest{
				ID:      "sba12345",
				Secrets: []string{"EXPOSED_KEY", "BOUND_KEY"},
				Wall: &host.WallRecord{
					ExposedSecrets: []string{"EXPOSED_KEY"},
					BoundSecrets: []api.SecretBind{{
						Name:   "BOUND_KEY",
						Header: "Authorization",
						Format: "Bearer {value}",
						Hosts:  []string{"api.example.com"},
					}},
				},
			},
		}
		received := map[string]api.Secret{
			"EXPOSED_KEY": "exposed-val",
			"BOUND_KEY":   "bound-val",
		}
		exposedEnv, missing, err := sup.splitAndArmSecrets(sup.m.Secrets, received)
		if err == nil {
			t.Fatal("expected error with nil egress")
		}
		if len(exposedEnv) != 0 {
			t.Fatalf("exposedEnv = %v, want empty on error", exposedEnv)
		}
		wantMissing := []string{"EXPOSED_KEY", "BOUND_KEY"}
		if !slices.Equal(missing, wantMissing) {
			t.Fatalf("missing = %v, want %v", missing, wantMissing)
		}
	})

	t.Run("classifier_only_key_reported_when_judge_arm_fails", func(t *testing.T) {
		c1, c2 := net.Pipe()
		go func() {
			sess := link.New(c2, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "init":
					res, _ := json.Marshal(egress.InitResult{CACertPEM: "stub-ca"})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				default:
					_ = w.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						Error: &proto.Error{Code: "internal", Message: "judge arm failed"},
					})
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		egClient, err := egress.NewClient(ctx, c1, egress.StartArgs{}, nil)
		if err != nil {
			t.Fatalf("egress.NewClient: %v", err)
		}
		defer egClient.Close()

		sup := &Supervisor{
			id:     "sbc12345",
			log:    slog.New(slog.DiscardHandler),
			egress: egClient,
			m: &host.Manifest{
				ID:      "sbc12345",
				Secrets: []string{"JUDGE_KEY"},
				Wall: &host.WallRecord{
					ClassifierKey: "JUDGE_KEY",
				},
			},
		}
		exposedEnv, missing, err := sup.splitAndArmSecrets(sup.m.Secrets, map[string]api.Secret{
			"JUDGE_KEY": "judge-secret",
		})
		if err == nil || !strings.Contains(err.Error(), "judge") {
			t.Fatalf("err = %v, want judge arm failure", err)
		}
		if len(exposedEnv) != 0 {
			t.Fatalf("exposedEnv = %v, want empty", exposedEnv)
		}
		if !slices.Equal(missing, []string{"JUDGE_KEY"}) {
			t.Fatalf("missing = %v, want [JUDGE_KEY]", missing)
		}
	})
}
