package supervisor_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestForgedStatusClaimShowsAsClaimed(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedWalledManifest(t, id, "claude")
	sb := newFakeSandbox(t)
	_ = runSupervisorBG(t, id, sb, supervisor.Options{TickInterval: 50 * time.Millisecond})

	_, ctlW := startFakeGuestLink(t, sb)
	hosttest.WaitFor(t, 5*time.Second, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	// 1. Send a forged status with control & bidi characters.
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:    "status",
		Session: id,
		State:   host.StateNeedsInput,
		Source:  "hook",
		Reason:  "Allow\x1b[31m\u202e evil",
	})
	hosttest.WaitFor(t, 5*time.Second, "forged status reflected as claimed", func() bool {
		list, err := host.List()
		return err == nil && len(list) == 1 && list[0].State == host.StateNeedsInput && list[0].Claimed
	})
	list, err := host.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if !list[0].Claimed {
		t.Fatalf("expected Claimed=true on guest status, got %+v", list[0])
	}
	if strings.ContainsAny(list[0].Reason, "\x1b\u202e") {
		t.Fatalf("unclean reason kept: %q", list[0].Reason)
	}

	// 2. Forged status claiming "exited", foreign session ID, and forged agent_id are all dropped.
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: id, State: host.StateExited, Source: "hook"})
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: "other222", State: host.StateIdle, Source: "hook"})
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "agent_id", Session: id, AgentID: "--dangerously-skip-permissions"})
	// Follow with a valid resize so we know the previous frames were processed.
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "resize", Session: id, Cols: 111, Rows: 33})
	hosttest.WaitFor(t, 5*time.Second, "resize processed", func() bool {
		raw, err := host.HolderRequest(id, "info", nil, time.Second)
		if err != nil {
			return false
		}
		var m host.Manifest
		return json.Unmarshal(raw, &m) == nil && m.Term.Cols == 111
	})

	raw, err := host.HolderRequest(id, "info", nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var m host.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Status.State != host.StateNeedsInput || !m.Status.Claimed {
		t.Fatalf("forged events altered status: %+v", m.Status)
	}
	if m.Agent.AgentSessionID != "" {
		t.Fatalf("forged agent_id was kept: %q", m.Agent.AgentSessionID)
	}
}

func TestDisallowedFrameClosesConnection(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedWalledManifest(t, id, "custom")
	sb := newFakeSandbox(t)
	_ = runSupervisorBG(t, id, sb, supervisor.Options{TickInterval: 50 * time.Millisecond})
	sess, _ := startFakeGuestLink(t, sb)

	hosttest.WaitFor(t, 5*time.Second, "supervisor socket", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	// Part A: disallowed frame from client closes connection immediately.
	conn, r, w := dialSupervisor(t, id)
	if err := w.Write(proto.Type(0xfe), []byte("bad")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := proto.Read(r); err == nil {
		t.Fatal("supervisor did not close connection on disallowed client frame")
	}
	_ = conn.Close()

	// Part B: hook op on session socket is refused with forbidden.
	_, err := host.HolderRequest(id, "hook", map[string]string{"event": "stop"}, 2*time.Second)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "forbidden" {
		t.Fatalf("hook on session socket = %v, want forbidden", err)
	}

	// Part C: hostile guest sends disallowed frame type during attach -> supervisor closes connection without forwarding it.
	go func() {
		st, err := sess.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		gr := bufio.NewReader(st)
		gw := proto.NewWriter(st)
		// Holder hello handshake
		_, _ = proto.Read(gr)
		_ = gw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "holder"})
		// Read TAttach
		_, _ = proto.Read(gr)
		_ = gw.WriteJSON(proto.TAttached, proto.Attached{Session: id, Mode: "full", From: 0, Live: 0})
		// Inject disallowed frame type (TInput is never valid guest->bridge!)
		_ = gw.Write(proto.TInput, []byte("forged-input"))
	}()

	conn2, r2, w2 := dialSupervisor(t, id)
	defer conn2.Close()
	if err := w2.WriteJSON(proto.TAttach, proto.Attach{Session: id, Cols: 80, Rows: 24, LastOffset: -1}); err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	f, err := proto.Read(r2)
	if err != nil || f.Type != proto.TAttached {
		t.Fatalf("expected TAttached, got %v, %v", f, err)
	}
	if f2, err := proto.Read(r2); err == nil {
		t.Fatalf("supervisor forwarded disallowed guest frame 0x%02x instead of closing connection", byte(f2.Type))
	}

	audit, err := os.ReadFile(paths.AuditLog(id))
	if err != nil || !bytes.Contains(audit, []byte(`"frame_refused"`)) {
		t.Fatalf("audit log lacks frame_refused (%v):\n%s", err, audit)
	}
}

func TestLinkSilentRaisesAlert(t *testing.T) {
	h := hosttest.New(t)
	id := host.NewID()
	seedWalledManifest(t, id, "custom")

	eventsFile := filepath.Join(h.Home, "alerts.out")
	if _, err := host.AlertsSet(api.AlertsSetArgs{Config: api.AlertsConfig{
		Events:       []string{alerts.LinkSilent},
		Delay:        "0s",
		Destinations: []api.AlertDestination{{Type: "command", Run: "cat >> " + eventsFile + "; echo >> " + eventsFile}},
	}}); err != nil {
		t.Fatal(err)
	}

	sb := newFakeSandbox(t)
	_ = runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 120 * time.Millisecond,
		TickInterval:     40 * time.Millisecond,
	})
	// Start guest without sending heartbeats.
	startFakeGuestLink(t, sb)

	hosttest.Eventually(t, "link_silent alert delivered", func() bool {
		b, _ := os.ReadFile(eventsFile)
		return strings.Contains(string(b), `"link_silent"`)
	})
	audit, err := os.ReadFile(paths.AuditLog(id))
	if err != nil || !bytes.Contains(audit, []byte(`"link_silent"`)) {
		t.Fatalf("audit log lacks link_silent (%v):\n%s", err, audit)
	}
}

func TestForgedGuestEndedStaysClaimedAndDoesNotBlindMonitoring(t *testing.T) {
	h := hosttest.New(t)
	id := host.NewID()
	seedWalledManifest(t, id, "custom")

	eventsFile := filepath.Join(h.Home, "alerts.out")
	if _, err := host.AlertsSet(api.AlertsSetArgs{Config: api.AlertsConfig{
		Events:       []string{alerts.LinkSilent, alerts.Failed},
		Delay:        "0s",
		Destinations: []api.AlertDestination{{Type: "command", Run: "cat >> " + eventsFile + "; echo >> " + eventsFile}},
	}}); err != nil {
		t.Fatal(err)
	}

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 150 * time.Millisecond,
		TickInterval:     40 * time.Millisecond,
	})
	_, ctlW := startFakeGuestLink(t, sb)
	hosttest.Eventually(t, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, 3*time.Second)
		return err == nil
	})

	// Hostile guest sends a forged clean "ended" event while keeping the sandbox alive.
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "ended", Session: id, ExitCode: 0})
	hosttest.Eventually(t, "guest ended claim recorded", func() bool {
		list, err := host.List()
		return err == nil && len(list) == 1 && list[0].State == host.StateExited && list[0].Claimed
	})

	// Monitoring must stay active: link_silent must still fire when heartbeats stop.
	hosttest.Eventually(t, "link_silent after forged ended", func() bool {
		b, _ := os.ReadFile(eventsFile)
		return strings.Contains(string(b), `"link_silent"`)
	})

	// When the sandbox later crashes, the trusted supervisor records the real
	// sandbox exit (Claimed: false, Source: "sandbox") rather than keeping the forged claim.
	_ = sb.killWith(supervisor.Exit{Code: 137, Signal: syscall.SIGKILL.String()})
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervisor exit: %v", err)
		}
	case <-time.After(hosttest.DefaultWaitTimeout):
		t.Fatal("supervisor did not exit after sandbox crash")
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status.Claimed || m.Status.Source != "sandbox" || m.Status.State != host.StateErrored || m.Status.ExitCode == nil || *m.Status.ExitCode != 137 {
		t.Fatalf("final status after sandbox crash = %+v, want trusted sandbox errored(137)", m.Status)
	}
}
