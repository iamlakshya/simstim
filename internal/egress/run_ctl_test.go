package egress

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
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
