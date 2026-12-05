package supervisor_test

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestSupervisorPolicyPushDoorAndModelTools(t *testing.T) {
	hosttest.New(t)

	id := host.NewID()
	seedWalledManifest(t, id, "claude")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Wall.Preset = "balanced"
	m.Wall.Unknown = "deny"
	m.Wall.PolicyTOML = `session = "test-` + id + `"
[sandbox]
preset = "balanced"
[network]
unknown = "deny"
`
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	starter := func(ctx context.Context, sid string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		supConn, egConn := net.Pipe()
		ap, err := egress.NewAddressPolicyWithHosts(nil)
		if err != nil {
			return nil, nil, err
		}
		sd := &egress.SafeDialer{
			Addrs:    ap,
			Resolver: holdTestResolver{netip.MustParseAddr("93.184.216.34")},
		}
		egCtx, egCancel := context.WithCancel(context.WithoutCancel(ctx))
		egDone := make(chan error, 1)
		go func() {
			egDone <- egress.RunOnConn(egCtx, sid, egConn, &egress.ServerOptions{
				Addrs:      ap,
				Dialer:     sd,
				SNITimeout: 2 * time.Second,
			})
		}()
		cl, err := egress.NewClient(ctx, supConn, args, sink)
		if err != nil {
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
			return nil, nil, err
		}
		stop := func() {
			_ = cl.Close()
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
		}
		return cl, stop, nil
	}

	sb := newFakeSandbox(t)
	_ = runSupervisorBG(t, id, sb, supervisor.Options{
		TickInterval:  50 * time.Millisecond,
		EgressStarter: starter,
	})
	_, _ = startFakeGuestLink(t, sb)

	hosttest.WaitFor(t, 5*time.Second, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	conn, r, w := dialSupervisor(t, id)
	defer func() { _ = conn.Close() }()

	// 1. Add a push grant live through supervisor policy.add.
	addPush := supervisorPolicyRequest(t, r, w, 1, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorPush),
		Target: "github.com/acme/widget",
	})
	if !addPush.OK {
		t.Fatalf("policy.add push failed: %+v", addPush.Error)
	}
	var pushRes api.PolicyRuleResult
	if err := json.Unmarshal(addPush.Result, &pushRes); err != nil {
		t.Fatalf("decode policy.add push result: %v", err)
	}
	if pushRes.Rule.Door != string(api.DoorPush) || pushRes.Rule.Target != "github.com/acme/widget" || pushRes.Rule.ID == "" {
		t.Fatalf("unexpected push rule: %+v", pushRes.Rule)
	}
	hasPush := func(snap api.PolicySnapshot, target string) bool {
		for _, rule := range snap.Rules {
			if rule.Door == string(api.DoorPush) && rule.Target == target {
				return true
			}
		}
		return false
	}
	if !hasPush(pushRes.Snapshot, "github.com/acme/widget") {
		t.Fatalf("push snapshot missing grant: %+v", pushRes.Snapshot.Rules)
	}

	// 2. Remove the push grant by rule ID through policy.rm.
	rmPush := supervisorPolicyRequest(t, r, w, 2, "policy.rm", api.PolicyRemoveArgs{
		ID:     id,
		Target: pushRes.Rule.ID,
	})
	if !rmPush.OK {
		t.Fatalf("policy.rm push failed: %+v", rmPush.Error)
	}
	var afterRm api.PolicySnapshot
	if err := json.Unmarshal(rmPush.Result, &afterRm); err != nil {
		t.Fatalf("decode policy.rm push result: %v", err)
	}
	if hasPush(afterRm, "github.com/acme/widget") {
		t.Fatalf("push grant still present after policy.rm: %+v", afterRm.Rules)
	}

	// 3. Re-add and revoke via policy.add deny on the push door.
	addPush2 := supervisorPolicyRequest(t, r, w, 3, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorPush),
		Target: "git.example.com/team/app",
	})
	if !addPush2.OK {
		t.Fatalf("second policy.add push failed: %+v", addPush2.Error)
	}
	denyPush := supervisorPolicyRequest(t, r, w, 4, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "deny",
		Door:   string(api.DoorPush),
		Target: "git.example.com/team/app",
	})
	if !denyPush.OK {
		t.Fatalf("policy.add deny push failed: %+v", denyPush.Error)
	}
	var denyRes api.PolicyRuleResult
	if err := json.Unmarshal(denyPush.Result, &denyRes); err != nil {
		t.Fatalf("decode deny push result: %v", err)
	}
	if hasPush(denyRes.Snapshot, "git.example.com/team/app") {
		t.Fatalf("push grant still present after deny push: %+v", denyRes.Snapshot.Rules)
	}

	// 4. Grant --tools live through supervisor policy.add and remove by rule ID.
	addTools := supervisorPolicyRequest(t, r, w, 5, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   api.DefaultPolicyDoor,
		Target: "api.anthropic.com",
		Tools:  []string{api.ModelToolWebFetch, api.ModelToolWebSearch},
	})
	if !addTools.OK {
		t.Fatalf("policy.add --tools failed: %+v", addTools.Error)
	}
	var toolsRes api.PolicyRuleResult
	if err := json.Unmarshal(addTools.Result, &toolsRes); err != nil {
		t.Fatalf("decode tools result: %v", err)
	}
	if toolsRes.Rule.Target != "api.anthropic.com" ||
		!slices.Contains(toolsRes.Rule.Tools, api.ModelToolWebFetch) ||
		!slices.Contains(toolsRes.Rule.Tools, api.ModelToolWebSearch) {
		t.Fatalf("unexpected tools rule: %+v", toolsRes.Rule)
	}
	hasTools := func(snap api.PolicySnapshot) bool {
		for _, rule := range snap.Rules {
			if rule.Target == "api.anthropic.com" && len(rule.Tools) > 0 {
				return true
			}
		}
		return false
	}
	if !hasTools(toolsRes.Snapshot) {
		t.Fatalf("snapshot missing model_tools rule: %+v", toolsRes.Snapshot.Rules)
	}

	rmTools := supervisorPolicyRequest(t, r, w, 6, "policy.rm", api.PolicyRemoveArgs{
		ID:     id,
		Target: toolsRes.Rule.ID,
	})
	if !rmTools.OK {
		t.Fatalf("policy.rm model_tools failed: %+v", rmTools.Error)
	}
	var afterToolsRm api.PolicySnapshot
	if err := json.Unmarshal(rmTools.Result, &afterToolsRm); err != nil {
		t.Fatalf("decode tools rm snapshot: %v", err)
	}
	if hasTools(afterToolsRm) {
		t.Fatalf("model_tools rule still present after policy.rm: %+v", afterToolsRm.Rules)
	}

	// 5. Reject --tools combined with the push door or deny action.
	badTools := supervisorPolicyRequest(t, r, w, 7, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorPush),
		Target: "github.com/acme/widget",
		Tools:  []string{api.ModelToolWebFetch},
	})
	if badTools.OK || badTools.Error == nil || !strings.Contains(badTools.Error.Message, "--tools") {
		t.Fatalf("expected bad_request for push+--tools, got %+v", badTools)
	}
}
