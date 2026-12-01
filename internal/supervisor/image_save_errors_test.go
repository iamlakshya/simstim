package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCollectSaveSentinelsPropagatesEgressError(t *testing.T) {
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
			case "sentinels":
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					Error: &proto.Error{Code: "internal", Message: "sentinel store unavailable"},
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

	s := &Supervisor{egress: egClient}
	got, err := s.collectSaveSentinels(ctx)
	if err == nil {
		t.Fatalf("collectSaveSentinels returned (%v, nil), want error", got)
	}
	if len(got) != 0 {
		t.Fatalf("expected nil/empty sentinel map on error, got %v", got)
	}
}
