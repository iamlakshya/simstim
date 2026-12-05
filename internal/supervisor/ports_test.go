package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestSupervisorCtlPortsAndMalformedFailClosed(t *testing.T) {
	hosttest.New(t)
	const id = "wctl2345"
	seedWalledManifest(t, id, "shell")

	sb := newFakeSandbox(t)
	runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     100 * time.Millisecond,
		StopGrace:        100 * time.Millisecond,
	})

	sess := link.New(sb.guestConn, link.Guest, link.Options{})
	t.Cleanup(func() { _ = sess.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl, err := sess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept ctl: %v", err)
	}
	r := bufio.NewReader(ctl)
	w := proto.NewWriter(ctl)

	// Answer start with CtlPorts: true so the supervisor queries ctl "ports".
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TRequest {
		t.Fatalf("read start: %v (%v)", f, err)
	}
	var startReq proto.Request
	if err := json.Unmarshal(f.Payload, &startReq); err != nil || startReq.Op != "start" {
		t.Fatalf("expected start, got %+v (%v)", startReq, err)
	}
	res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24, CtlPorts: true})
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: startReq.ID, OK: true, Result: res}); err != nil {
		t.Fatal(err)
	}

	var portsCalls atomic.Int32
	go func() {
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "stop":
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
				return
			case "ports":
				if portsCalls.Add(1) == 1 {
					b, _ := json.Marshal([]api.Port{
						{Port: 8765, Address: "0.0.0.0", PID: 42, Process: "python3\x1b[31m\u202e"},
					})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: b})
				} else {
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"evil":"object"}`)})
				}
			}
		}
	}()

	hosttest.WaitFor(t, 5*time.Second, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	// Grant port 8765 so we verify ctl ports merges Claimed + Granted + cleans strings.
	if _, err := host.HolderRequest(id, "port.grant", map[string]int{"port": 8765}, 2*time.Second); err != nil {
		t.Fatalf("port.grant: %v", err)
	}
	raw, err := host.HolderRequest(id, "ports", nil, 2*time.Second)
	if err != nil {
		t.Fatalf("ports via ctl: %v", err)
	}
	var got []api.Port
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal ports: %v", err)
	}
	if len(got) != 1 || got[0].Port != 8765 || !got[0].Claimed || !got[0].Granted || !strings.HasPrefix(got[0].Process, "python3") || strings.ContainsAny(got[0].Process, "\x1b\u202e") {
		t.Fatalf("ports = %+v, want single cleaned claimed+granted port 8765", got)
	}

	// Second call returns a malformed non-array object: must fail closed with protocol error.
	_, err = host.HolderRequest(id, "ports", nil, 2*time.Second)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "protocol" {
		t.Fatalf("malformed ctl ports = %v, want protocol error", err)
	}
}
