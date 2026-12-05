package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestSupervisorPolicyReplaceCASAndLockdown(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	// Wire an in-process egress server + client pair so Reload + PolicyCheck run live.
	c1, c2 := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- egress.RunOnConn(context.Background(), "srep1", c2, nil)
	}()

	initialLayers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
			Network: &api.LayerNetwork{Allow: []string{"broad.example.com"}, Unknown: "allow"},
		},
		{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				Allow: []string{"sess-only.example.com"},
				Deny:  []string{"broad.example.com"},
			},
		},
	}
	initPol, err := grant.Merge(initialLayers, grant.MergeOptions{Floor: "process", Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	initTOML := grant.BuildEgressTOML(initPol, "rep-sess", "claude")

	egClient, err := egress.NewClient(context.Background(), c1, egress.StartArgs{
		Session:    "rep-sess",
		SessionID:  "srep1",
		Agent:      "claude",
		PolicyTOML: initTOML,
	}, nil)
	if err != nil {
		t.Fatalf("egress.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = egClient.Close()
		<-egDone
	})

	m := &host.Manifest{
		Schema: 1,
		ID:     "srep1",
		Name:   "rep-sess",
		Agent:  host.AgentInfo{Kind: "claude"},
		Layers: initPol.Layers,
		Policy: initPol,
		Wall: &host.WallRecord{
			Level:      "process",
			Driver:     "bwrap",
			Floor:      "process",
			Preset:     "open",
			Unknown:    "allow",
			PolicyTOML: initTOML,
		},
	}
	audit, err := openAuditLog(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatalf("openAuditLog: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	sup := &Supervisor{
		id:       "srep1",
		m:        m,
		sessions: map[string]*sandboxSession{"srep1": {id: "srep1", m: m}},
		egress:   egClient,
		audit:    audit,
	}

	callReplace := func(args api.PolicyReplaceArgs) proto.Response {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		rawArgs, _ := json.Marshal(args)
		go func() {
			w := proto.NewWriter(p2)
			sup.handlePolicyReplace(w, proto.Request{ID: 1, Op: api.OpPolicyReplace, Args: rawArgs})
		}()
		f, err := proto.Read(bufio.NewReader(p1))
		if err != nil {
			t.Fatalf("read response frame: %v", err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		return resp
	}

	// 1. Replace with newer layers (deny x.example.com, raise wall to microvm).
	newerLayers := []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{Wall: "microvm", Preset: "open"},
		Network: &api.LayerNetwork{Allow: []string{"broad.example.com"}, Deny: []string{"x.example.com"}, Unknown: "allow"},
	}}
	r1 := callReplace(api.PolicyReplaceArgs{
		ID:           "srep1",
		ExpectedHash: initPol.LayersHash,
		Layers:       newerLayers,
	})
	if !r1.OK {
		t.Fatalf("r1 failed: %+v", r1.Error)
	}
	var res1 api.PolicyReplaceResult
	if err := json.Unmarshal(r1.Result, &res1); err != nil {
		t.Fatalf("decode res1: %v", err)
	}
	if res1.LayersHash == initPol.LayersHash {
		t.Fatal("LayersHash did not change after policy.replace")
	}
	if len(res1.NextStart) == 0 || res1.NextStart[0] != "sandbox.wall=microvm" {
		t.Errorf("NextStart = %v, want sandbox.wall=microvm", res1.NextStart)
	}

	// 2. Out-of-order older replace carrying stale initPol.LayersHash MUST be refused,
	// returning current res1.LayersHash and keeping the newer layers intact.
	rStale := callReplace(api.PolicyReplaceArgs{
		ID:           "srep1",
		ExpectedHash: initPol.LayersHash,
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "open"},
			Network: &api.LayerNetwork{Unknown: "allow"},
		}},
	})
	if rStale.OK || rStale.Error == nil || rStale.Error.Code != "hash_mismatch" {
		t.Fatalf("stale replace = %+v, want hash_mismatch", rStale)
	}
	var dm map[string]string
	_ = json.Unmarshal(rStale.Error.Data, &dm)
	if dm["layers_hash"] != res1.LayersHash {
		t.Fatalf("hash_mismatch layers_hash = %q, want %q", dm["layers_hash"], res1.LayersHash)
	}
	// Verify egress still refuses x.example.com from newer layers.
	decX, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "x.example.com"})
	if err != nil || decX.Action != "deny" {
		t.Fatalf("PolicyCheck(x.example.com) = %+v err=%v, want deny", decX, err)
	}

	// 3. Lockdown: unknown refused, session allow paused, session deny on broad.example.com holds!
	en := true
	rLock := callReplace(api.PolicyReplaceArgs{ID: "srep1", Lockdown: &en})
	if !rLock.OK {
		t.Fatalf("lockdown failed: %+v", rLock.Error)
	}
	decUnk, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "random-site.example.org"})
	if err != nil || decUnk.Action != "deny" {
		t.Fatalf("PolicyCheck(unknown under lockdown) = %+v err=%v, want deny", decUnk, err)
	}
	decSessAllow, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "sess-only.example.com"})
	if err != nil || decSessAllow.Action != "deny" {
		t.Fatalf("PolicyCheck(session allow under lockdown) = %+v err=%v, want deny (paused)", decSessAllow, err)
	}
	decSessDeny, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "broad.example.com"})
	if err != nil || decSessDeny.Action != "deny" {
		t.Fatalf("PolicyCheck(session deny under lockdown) = %+v err=%v, want deny", decSessDeny, err)
	}

	// 4. Lift lockdown: session allow resumes immediately!
	off := false
	rLift := callReplace(api.PolicyReplaceArgs{ID: "srep1", Lockdown: &off})
	if !rLift.OK {
		t.Fatalf("lift lockdown failed: %+v", rLift.Error)
	}
	decSessAllowAfter, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "sess-only.example.com"})
	if err != nil || decSessAllowAfter.Action != "allow" {
		t.Fatalf("PolicyCheck(session allow after lift) = %+v err=%v, want allow", decSessAllowAfter, err)
	}
}

func TestSupervisorLockdownBlocksSessionAllowsAndSerializesConcurrentOps(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	c1, c2 := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- egress.RunOnConn(context.Background(), "slck1", c2, nil)
	}()

	exp := time.Now().UTC().Add(30 * time.Minute)
	initialLayers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
			Network: &api.LayerNetwork{Unknown: "allow"},
		},
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{{
				ID:        api.PolicyRuleID("session", "", "allow", "net", "timed.example.com", ""),
				Action:    "allow",
				Door:      "net",
				Target:    "timed.example.com",
				Layer:     api.LayerSession,
				ExpiresAt: &exp,
			}},
		},
	}
	initPol, err := grant.Merge(initialLayers, grant.MergeOptions{Floor: "process", Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	initTOML := grant.BuildEgressTOML(initPol, "lck-sess", "claude")

	egClient, err := egress.NewClient(context.Background(), c1, egress.StartArgs{
		Session:    "lck-sess",
		SessionID:  "slck1",
		Agent:      "claude",
		PolicyTOML: initTOML,
	}, nil)
	if err != nil {
		t.Fatalf("egress.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = egClient.Close()
		<-egDone
	})

	m := &host.Manifest{
		Schema: 1,
		ID:     "slck1",
		Name:   "lck-sess",
		Agent:  host.AgentInfo{Kind: "claude"},
		Layers: initPol.Layers,
		Policy: initPol,
		Wall: &host.WallRecord{
			Level:      "process",
			Driver:     "bwrap",
			Floor:      "process",
			Preset:     "open",
			Unknown:    "allow",
			PolicyTOML: initTOML,
		},
	}
	audit, err := openAuditLog(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatalf("openAuditLog: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	sup := &Supervisor{
		id:       "slck1",
		m:        m,
		sessions: map[string]*sandboxSession{"slck1": {id: "slck1", m: m}},
		egress:   egClient,
		audit:    audit,
	}

	callOp := func(op string, args any) proto.Response {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		rawArgs, _ := json.Marshal(args)
		go func() {
			w := proto.NewWriter(p2)
			req := proto.Request{ID: 1, Op: op, Args: rawArgs}
			switch op {
			case api.OpPolicyReplace:
				sup.handlePolicyReplace(w, req)
			case api.OpPolicyAdd:
				sup.handlePolicyAdd(w, req)
			case api.OpPolicyRm:
				sup.handlePolicyRemove(w, req)
			case api.OpHoldAnswer:
				sup.handleHoldAnswer(w, req)
			}
		}()
		f, err := proto.Read(bufio.NewReader(p1))
		if err != nil {
			t.Fatalf("read %s response: %v", op, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("unmarshal %s response: %v", op, err)
		}
		return resp
	}

	// 1. Activate lockdown.
	en := true
	if r := callOp(api.OpPolicyReplace, api.PolicyReplaceArgs{ID: "slck1", Lockdown: &en}); !r.OK {
		t.Fatalf("enable lockdown: %+v", r.Error)
	}

	// 2. Adding a session allow during lockdown MUST NOT bypass lockdown live.
	if r := callOp(api.OpPolicyAdd, api.PolicyAddArgs{ID: "slck1", Action: "allow", Door: "net", Target: "new-allow.example.com"}); !r.OK {
		t.Fatalf("policy.add allow under lockdown: %+v", r.Error)
	}
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "new-allow.example.com"}); err != nil || dec.Action != "deny" {
		t.Fatalf("new-allow.example.com under lockdown = %+v err=%v, want deny (paused)", dec, err)
	}

	// 3. Answering a hold with allow during lockdown is refused with policy_locked.
	if r := callOp(api.OpHoldAnswer, api.HoldAnswerArgs{ID: "slck1", HoldID: "h1", Action: "session"}); r.OK || r.Error == nil || r.Error.Code != "policy_locked" {
		t.Fatalf("hold.answer allow under lockdown = %+v, want policy_locked", r)
	}

	// 4. Removing a rule during lockdown MUST NOT re-enable paused timed session grants.
	if r := callOp(api.OpPolicyAdd, api.PolicyAddArgs{ID: "slck1", Action: "deny", Door: "net", Target: "temp-deny.example.com"}); !r.OK {
		t.Fatalf("policy.add deny under lockdown: %+v", r.Error)
	}
	if r := callOp(api.OpPolicyRm, api.PolicyRemoveArgs{ID: "slck1", Target: "temp-deny.example.com"}); !r.OK {
		t.Fatalf("policy.rm under lockdown: %+v", r.Error)
	}
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "timed.example.com"}); err != nil || dec.Action != "deny" {
		t.Fatalf("timed.example.com after policy.rm under lockdown = %+v err=%v, want deny", dec, err)
	}

	// 5. Concurrent policy.replace + policy.add serializes cleanly under -race
	// without losing lockdown or clobbering manifest layers.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 5 {
			_ = callOp(api.OpPolicyAdd, api.PolicyAddArgs{
				ID: "slck1", Action: "deny", Door: "net",
				Target: "conc-deny-" + string(rune('a'+i)) + ".example.com",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for range 5 {
			_ = callOp(api.OpPolicyReplace, api.PolicyReplaceArgs{
				ID: "slck1",
				Layers: []api.Layer{{
					Kind:    api.LayerAll,
					Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
					Network: &api.LayerNetwork{Unknown: "allow"},
				}},
			})
		}
	}()
	wg.Wait()
	sup.mu.Lock()
	stillLocked := grant.HasLockdownLayer(sup.m.Layers)
	sup.mu.Unlock()
	if !stillLocked {
		t.Fatal("lockdown layer lost during concurrent policy.replace + policy.add")
	}

	// 6. Lifting lockdown activates the previously paused session allow.
	off := false
	if r := callOp(api.OpPolicyReplace, api.PolicyReplaceArgs{ID: "slck1", Lockdown: &off}); !r.OK {
		t.Fatalf("lift lockdown: %+v", r.Error)
	}
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "new-allow.example.com"}); err != nil || dec.Action != "allow" {
		t.Fatalf("new-allow.example.com after lift = %+v err=%v, want allow", dec, err)
	}
}

func TestPolicyReplaceAndReloadKeepPreviousPolicyWhenTimedGrantReplayFails(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	c1, c2 := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- egress.RunOnConn(context.Background(), "satm1", c2, nil)
	}()

	exp := time.Now().UTC().Add(30 * time.Minute)
	// Start with an active timed session grant targeting api.anthropic.com
	// (which is a registered model gateway host, so egress rejects replaying it
	// as a direct net grant) under a locked-down session.
	initialLayers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
			Network: &api.LayerNetwork{Unknown: "allow"},
		},
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{{
				ID:        api.PolicyRuleID("session", "", "allow", "net", "api.anthropic.com", ""),
				Action:    "allow",
				Door:      "net",
				Target:    "api.anthropic.com",
				Layer:     api.LayerSession,
				ExpiresAt: &exp,
			}},
		},
		{
			Kind:    api.LayerLockdown,
			Sandbox: &api.LayerSandbox{Preset: "locked"},
			Network: &api.LayerNetwork{Unknown: "deny"},
		},
	}
	initPol, err := grant.Merge(initialLayers, grant.MergeOptions{Floor: "process", Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	initTOML := grant.BuildEgressTOML(initPol, "atm-sess", "claude")

	egClient, err := egress.NewClient(context.Background(), c1, egress.StartArgs{
		Session:    "atm-sess",
		SessionID:  "satm1",
		Agent:      "claude",
		PolicyTOML: initTOML,
	}, nil)
	if err != nil {
		t.Fatalf("egress.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = egClient.Close()
		<-egDone
	})

	m := &host.Manifest{
		Schema: 1,
		ID:     "satm1",
		Name:   "atm-sess",
		Agent:  host.AgentInfo{Kind: "claude"},
		Layers: initPol.Layers,
		Policy: initPol,
		Wall: &host.WallRecord{
			Level:      "process",
			Driver:     "process",
			Floor:      "process",
			Preset:     "locked",
			Unknown:    "deny",
			PolicyTOML: initTOML,
		},
	}
	audit, err := openAuditLog(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatalf("openAuditLog: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	sup := &Supervisor{
		id:       "satm1",
		m:        m,
		sessions: map[string]*sandboxSession{"satm1": {id: "satm1", m: m}},
		egress:   egClient,
		audit:    audit,
	}

	callOp := func(op string, args any) proto.Response {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		rawArgs, _ := json.Marshal(args)
		go func() {
			w := proto.NewWriter(p2)
			req := proto.Request{ID: 1, Op: op, Args: rawArgs}
			switch op {
			case api.OpPolicyReplace:
				sup.handlePolicyReplace(w, req)
			case "policy.reload":
				sup.handlePolicyReload(w, req)
			}
		}()
		f, err := proto.Read(bufio.NewReader(p1))
		if err != nil {
			t.Fatalf("read %s response: %v", op, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("unmarshal %s response: %v", op, err)
		}
		return resp
	}

	// Confirm lockdown currently refuses unknown hosts.
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "relaxed-site.example.org"}); err != nil || dec.Action != "deny" {
		t.Fatalf("baseline PolicyCheck = %+v err=%v, want deny under lockdown", dec, err)
	}

	// 1. Lifting lockdown via policy.replace fails during timed grant validation;
	// egress MUST keep lockdown active and manifest hash/lockdown MUST remain intact.
	off := false
	origHash := initPol.LayersHash
	rLift := callOp(api.OpPolicyReplace, api.PolicyReplaceArgs{ID: "satm1", Lockdown: &off})
	if rLift.OK {
		t.Fatalf("policy.replace lift with unreplayable timed grant succeeded unexpectedly: %+v", rLift)
	}
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "relaxed-site.example.org"}); err != nil || dec.Action != "deny" {
		t.Fatalf("egress relaxed despite policy.replace error: %+v err=%v, want deny", dec, err)
	}
	sup.mu.Lock()
	gotHash := sup.m.Policy.LayersHash
	stillLocked := grant.HasLockdownLayer(sup.m.Layers)
	sup.mu.Unlock()
	if gotHash != origHash || !stillLocked {
		t.Fatalf("manifest changed on failed policy.replace: hash=%q (want %q), locked=%v", gotHash, origHash, stillLocked)
	}

	// 2. policy.reload on a non-lockdown restrictive layered manifest relaxing to
	// open when a timed session grant fails MUST likewise leave egress restricted.
	restrictedLayers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "locked"},
			Network: &api.LayerNetwork{Unknown: "deny"},
		},
		initialLayers[1], // unreplayable timed session grant
	}
	restPol, err := grant.Merge(restrictedLayers, grant.MergeOptions{Floor: "process", Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge(restricted): %v", err)
	}
	restTOML := grant.BuildEgressTOML(restPol, "atm-sess", "claude")
	if err := egClient.Reload(context.Background(), restTOML); err != nil {
		t.Fatalf("egClient.Reload(restricted): %v", err)
	}
	sup.mu.Lock()
	sup.m.Layers = restPol.Layers
	sup.m.Policy = restPol
	sup.m.Wall.Preset = "locked"
	sup.m.Wall.Unknown = "deny"
	sup.m.Wall.PolicyTOML = restTOML
	sup.mu.Unlock()

	rReload := callOp("policy.reload", egress.ReloadArgs{
		PolicyTOML: "[sandbox]\npreset = \"open\"\n[network]\nunknown = \"allow\"\n",
	})
	if rReload.OK {
		t.Fatalf("policy.reload with unreplayable timed grant succeeded unexpectedly: %+v", rReload)
	}
	if dec, err := egClient.PolicyCheck(context.Background(), api.PolicyCheckArgs{Target: "relaxed-site.example.org"}); err != nil || dec.Action != "deny" {
		t.Fatalf("egress relaxed despite policy.reload error: %+v err=%v, want deny", dec, err)
	}
	sup.mu.Lock()
	gotHashAfterReload := sup.m.Policy.LayersHash
	sup.mu.Unlock()
	if gotHashAfterReload != restPol.LayersHash {
		t.Fatalf("manifest changed on failed policy.reload: hash=%q, want %q", gotHashAfterReload, restPol.LayersHash)
	}
}
