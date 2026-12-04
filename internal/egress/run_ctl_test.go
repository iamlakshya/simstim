package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestDispatchCtlArmSecretsAtomicOnInvalidHost(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/arm-atomic",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	secretVal := "sk-ant-secret-atomic-test-1234567890"
	args, err := json.Marshal(ArmSecretsArgs{
		Secrets: []BoundCredential{
			{
				Name:   "ANTHROPIC_API_KEY",
				Route:  "anthropic",
				Header: "x-api-key",
				Format: "{value}",
				Hosts:  []string{"api.example.com"},
				Value:  api.Secret(secretVal),
			},
			{
				Name:   "BAD_SECRET",
				Header: "Authorization",
				Format: "Bearer {value}",
				Hosts:  []string{"bad host with spaces!"},
				Value:  api.Secret("ghp_badhostvalue123456789012345678901234"),
			},
		},
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	resp := dispatchCtlRequest(proto.Request{ID: 1, Op: "secrets.arm", Args: args}, srv, "s/arm-atomic")
	if resp.OK || resp.Error == nil || resp.Error.Code != "bad_secret" {
		t.Fatalf("resp = %+v, want bad_secret error", resp)
	}
	if _, _, _, ok := srv.Secrets.Lookup("anthropic"); ok {
		t.Fatal("failed secrets.arm left route credential armed in SecretStore")
	}
	if srv.Mint.HasBoundHost("api.example.com") {
		t.Fatal("failed secrets.arm left bound host registered in MintRegistry")
	}
	if intercept, _ := srv.Engine.ShouldIntercept("api.example.com", 443); intercept {
		t.Fatal("failed secrets.arm left bound host registered in Engine")
	}
	// Sanity: a valid batch still arms and merges into Redactor.
	goodArgs, err := json.Marshal(ArmSecretsArgs{
		Secrets: []BoundCredential{
			{
				Name:   "ANTHROPIC_API_KEY",
				Route:  "anthropic",
				Header: "x-api-key",
				Format: "{value}",
				Hosts:  []string{"api.example.com"},
				Value:  api.Secret(secretVal),
			},
		},
	})
	if err != nil {
		t.Fatalf("Marshal good: %v", err)
	}
	goodResp := dispatchCtlRequest(proto.Request{ID: 2, Op: "secrets.arm", Args: goodArgs}, srv, "s/arm-atomic")
	if !goodResp.OK {
		t.Fatalf("valid secrets.arm failed: %+v", goodResp.Error)
	}
	if red := srv.Redactor.Path("/" + secretVal); strings.Contains(red, secretVal) {
		t.Fatalf("valid secrets.arm was not merged into Redactor: %q", red)
	}
}

func TestDispatchCtlResetsClassifierRefusalsOnPolicyOpsAndHoldAnswers(t *testing.T) {
	rdapOff := false
	eng, err := NewEngine(Config{
		Session: "s/ctl-reset",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownClassify},
		Classifier: api.ClassifierConfig{
			Unsure:   api.ClassifierUnsureAsk,
			MaxScope: api.ClassifierScopeSession,
			RDAP:     &rdapOff,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	pauseClassifier := func() {
		cl := srv.classifier()
		if cl == nil {
			t.Fatal("expected active classifier")
		}
		for i := range 5 {
			cl.RecordRefusal(fmt.Sprintf("refused-%d.example", i))
		}
		res := cl.Classify(context.Background(), classify.Input{Host: "paused-probe.example", Port: 443})
		if res.Rule != "classify:paused" {
			t.Fatalf("expected classify:paused after 5 distinct refusals, got %+v", res)
		}
	}
	assertUnpaused := func(opName string) {
		res := srv.classifier().Classify(context.Background(), classify.Input{Host: "paused-probe.example", Port: 443})
		if res.Rule == "classify:paused" {
			t.Fatalf("%s left classifier refusal breaker paused: %+v", opName, res)
		}
	}

	// 1. policy.allow_push resets classifier refusals.
	pauseClassifier()
	pushArgs, _ := json.Marshal(TargetArgs{Target: "github.com/acme/app"})
	if resp := dispatchCtlRequest(proto.Request{ID: 1, Op: "policy.allow_push", Args: pushArgs}, srv, "s/ctl-reset"); !resp.OK {
		t.Fatalf("policy.allow_push failed: %+v", resp.Error)
	}
	assertUnpaused("policy.allow_push")

	// 2. policy.deny_push resets classifier refusals.
	pauseClassifier()
	if resp := dispatchCtlRequest(proto.Request{ID: 2, Op: "policy.deny_push", Args: pushArgs}, srv, "s/ctl-reset"); !resp.OK {
		t.Fatalf("policy.deny_push failed: %+v", resp.Error)
	}
	assertUnpaused("policy.deny_push")

	// 3. policy.deny resets classifier refusals.
	pauseClassifier()
	denyArgs, _ := json.Marshal(TargetArgs{Target: "blocked.example"})
	if resp := dispatchCtlRequest(proto.Request{ID: 3, Op: "policy.deny", Args: denyArgs}, srv, "s/ctl-reset"); !resp.OK {
		t.Fatalf("policy.deny failed: %+v", resp.Error)
	}
	assertUnpaused("policy.deny")

	// 4. policy.rm resets classifier refusals.
	pauseClassifier()
	if resp := dispatchCtlRequest(proto.Request{ID: 4, Op: "policy.rm", Args: denyArgs}, srv, "s/ctl-reset"); !resp.OK {
		t.Fatalf("policy.rm failed: %+v", resp.Error)
	}
	assertUnpaused("policy.rm")

	// 5. hold.answer ("once" and "session") reset classifier refusals.
	for _, action := range []string{"once", "session"} {
		hres := srv.Holds.OpenWithoutWaiting("hold-"+action+".example", 443)
		if hres.HoldID == "" {
			t.Fatalf("OpenWithoutWaiting(%s) returned empty HoldID: %+v", action, hres)
		}
		pauseClassifier()
		ansArgs, _ := json.Marshal(HoldAnswerArgs{HoldID: hres.HoldID, Action: action})
		if resp := dispatchCtlRequest(proto.Request{ID: 5, Op: "hold.answer", Args: ansArgs}, srv, "s/ctl-reset"); !resp.OK {
			t.Fatalf("hold.answer(%s) failed: %+v", action, resp.Error)
		}
		assertUnpaused("hold.answer:" + action)
	}
}

func TestGuardRefusalQuotesSessionAndHost(t *testing.T) {
	ref := &guardRefusal{what: "mcp", grant: "mcp", why: "mcp disabled"}
	msg := ref.message("my host/sess;touch pwn", "api.anthropic.com")
	if !strings.Contains(msg, "--in 'my host/sess;touch pwn'") {
		t.Fatalf("guardRefusal.message did not shell-quote session: %q", msg)
	}
}

func TestDispatchCtlArmSecretsAndDecoysEvictOpenSpliceFlows(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/arm-evict",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"secret.example:443", "decoy.example:443", "keep.example:443"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	registerSplice := func(host string) (context.Context, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		unreg, ok := srv.registerFlow(&activeFlow{kind: flowSplice, host: host, port: 443, cancel: cancel})
		if !ok {
			t.Fatalf("registerFlow(%s) unexpectedly refused", host)
		}
		return ctx, func() { unreg(); cancel() }
	}
	secCtx, stopSec := registerSplice("secret.example")
	defer stopSec()
	decCtx, stopDec := registerSplice("decoy.example")
	defer stopDec()
	keepCtx, stopKeep := registerSplice("keep.example")
	defer stopKeep()

	secArgs, _ := json.Marshal(ArmSecretsArgs{
		Secrets: []BoundCredential{{
			Name:   "API_TOKEN",
			Header: "Authorization",
			Format: "Bearer {value}",
			Hosts:  []string{"secret.example"},
			Value:  api.Secret("tok_arm_evict_1234567890"),
		}},
	})
	if resp := dispatchCtlRequest(proto.Request{ID: 1, Op: "secrets.arm", Args: secArgs}, srv, "s/arm-evict"); !resp.OK {
		t.Fatalf("secrets.arm failed: %+v", resp.Error)
	}
	if secCtx.Err() == nil {
		t.Fatal("secrets.arm did not evict open spliced flow to newly bound host")
	}
	if decCtx.Err() != nil || keepCtx.Err() != nil {
		t.Fatal("secrets.arm evicted unrelated spliced flows")
	}

	decArgs, _ := json.Marshal(ArmDecoysArgs{
		Decoys: []DecoyTripwire{{
			Name:   "aws-decoy",
			Values: []string{"AKIAIOSFODNN7EXAMPLE"},
			Hosts:  []string{"decoy.example"},
		}},
	})
	if resp := dispatchCtlRequest(proto.Request{ID: 2, Op: "decoys.arm", Args: decArgs}, srv, "s/arm-evict"); !resp.OK {
		t.Fatalf("decoys.arm failed: %+v", resp.Error)
	}
	if decCtx.Err() == nil {
		t.Fatal("decoys.arm did not evict open spliced flow to newly armed decoy host")
	}
	if keepCtx.Err() != nil {
		t.Fatal("decoys.arm evicted unrelated spliced flow")
	}
}
