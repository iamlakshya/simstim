package host

import (
	"errors"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCheckWalledSettingsBudgetsAndPolicyTOML(t *testing.T) {
	ws, err := checkWalledSettings(NewArgs{
		PackageManagers: "guarded",
		MinReleaseAge:   "7d",
		ModelBudget:     250000,
		UploadBudget:    "8M",
	})
	if err != nil {
		t.Fatalf("checkWalledSettings(valid): %v", err)
	}
	if ws.modelBudget != 250000 || ws.uploadBudget != "8M" {
		t.Fatalf("ws = %+v", ws)
	}
	toml := buildSessionPolicyTOML("balanced", ws)
	cfg, err := egress.ParsePolicy([]byte(toml))
	if err != nil {
		t.Fatalf("ParsePolicy(balanced): %v\n%s", err, toml)
	}
	if cfg.Sandbox.Preset != egress.PresetBalanced || cfg.Network.ModelBudget != 250000 ||
		cfg.Network.UploadBudget != "8M" || cfg.Network.MinReleaseAge != "7d" {
		t.Errorf("parsed policy = %+v\n%s", cfg, toml)
	}

	// Decision 0060: network.lan = false serialises into [network] and open preset is preserved.
	lanFalse := false
	wsNoLAN, err := checkWalledSettings(NewArgs{
		Preset:     "open",
		NetworkLAN: &lanFalse,
	})
	if err != nil {
		t.Fatalf("checkWalledSettings(open, lan=false): %v", err)
	}
	tomlNoLAN := buildSessionPolicyTOML("open", wsNoLAN)
	cfgNoLAN, err := egress.ParsePolicy([]byte(tomlNoLAN))
	if err != nil {
		t.Fatalf("ParsePolicy(open, lan=false): %v\n%s", err, tomlNoLAN)
	}
	if cfgNoLAN.Sandbox.Preset != egress.PresetOpen || cfgNoLAN.Network.LAN == nil || *cfgNoLAN.Network.LAN {
		t.Errorf("parsed policy = %+v\n%s", cfgNoLAN, tomlNoLAN)
	}

	if _, err := checkWalledSettings(NewArgs{ModelBudget: -5}); err == nil {
		t.Error("expected error for negative model_budget")
	}
	if _, err := checkWalledSettings(NewArgs{UploadBudget: "bad"}); err == nil {
		t.Error("expected error for invalid upload_budget")
	}

	// infoFrom clones Usage onto SessionInfo without sharing the map.
	m := &Manifest{
		ID: "abcd2345", Name: "budget-test",
		Usage: &api.SessionUsage{
			Total:   api.TokenUsage{TotalTokens: 120, Requests: 1},
			ByModel: map[string]api.TokenUsage{"gpt-5": {Model: "gpt-5", TotalTokens: 120, Requests: 1}},
			Budget:  500,
		},
	}
	info := infoFrom(m, false)
	if info.Usage == nil || info.Usage.Total.TotalTokens != 120 || info.Usage.Budget != 500 {
		t.Fatalf("infoFrom Usage = %+v", info.Usage)
	}
	info.Usage.ByModel["gpt-5"] = api.TokenUsage{TotalTokens: 9999}
	if m.Usage.ByModel["gpt-5"].TotalTokens != 120 {
		t.Error("infoFrom shared ByModel map with Manifest")
	}
}

func TestWalledSettingsPushAndModelToolsPolicyTOMLRoundTrip(t *testing.T) {
	ws, err := checkWalledSettings(NewArgs{
		Preset:      "balanced",
		NetworkPush: []string{"https://github.com/Acme/App.git", "github.com/acme/app"},
		NetworkModelTools: map[string][]string{
			"API.Anthropic.com": {"web_fetch", "web_search"},
		},
	})
	if err != nil {
		t.Fatalf("checkWalledSettings(push+model_tools): %v", err)
	}
	if len(ws.push) != 1 || ws.push[0] != "github.com/acme/app" {
		t.Fatalf("ws.push = %v, want [github.com/acme/app]", ws.push)
	}
	rawTOML := buildSessionPolicyTOML("balanced", ws)
	cfg, err := egress.ParsePolicy([]byte(rawTOML))
	if err != nil {
		t.Fatalf("egress.ParsePolicy failed on generated TOML:\n%s\nerr: %v", rawTOML, err)
	}
	eng, err := egress.NewEngine(cfg)
	if err != nil {
		t.Fatalf("egress.NewEngine: %v", err)
	}
	if !eng.IsPushAllowed("github.com", "acme/app") {
		t.Errorf("egress engine did not allow push to github.com/acme/app from TOML:\n%s", rawTOML)
	}
	if !eng.ToolAllowed("api.anthropic.com", egress.ToolGrantWebFetch) {
		t.Errorf("egress engine did not enable web_fetch for api.anthropic.com from TOML:\n%s", rawTOML)
	}
	if !eng.ToolAllowed("api.anthropic.com", egress.ToolGrantWebSearch) {
		t.Errorf("egress engine did not enable web_search for api.anthropic.com from TOML:\n%s", rawTOML)
	}
	if eng.ToolAllowed("api.anthropic.com", egress.ToolGrantMCP) {
		t.Errorf("egress engine unexpectedly enabled mcp for api.anthropic.com")
	}

	if _, err := checkWalledSettings(NewArgs{NetworkPush: []string{"github.com/acme/*"}}); err == nil {
		t.Error("expected error for wildcard network_push")
	}
	if _, err := checkWalledSettings(NewArgs{NetworkModelTools: map[string][]string{"api.anthropic.com": {"not_a_tool"}}}); err == nil {
		t.Error("expected error for unknown network_model_tools grant")
	}
}

func TestFillWallInfoDigestAndImageWallSettings(t *testing.T) {
	// fillWallInfo populates Image and ImageDigest from Manifest.Image.
	m := &Manifest{
		ID: "abcd2345",
		Image: &ManifestImage{
			Ref:            image.DefaultRef,
			Digest:         image.DefaultDigest,
			PlatformDigest: "sha256:" + strings.Repeat("1", 64),
			RootHash:       strings.Repeat("2", 64),
		},
		Wall: &WallRecord{
			Level:  "process",
			Driver: "process",
		},
	}
	info := infoFrom(m, false)
	if info.Wall == nil || info.Wall.Image != image.DefaultRef || info.Wall.ImageDigest != m.Image.PlatformDigest {
		t.Fatalf("infoFrom Wall = %+v, want Image=%q ImageDigest=%q", info.Wall, image.DefaultRef, m.Image.PlatformDigest)
	}

	// checkWalledSettings allows --image on process/gvisor/microvm and refuses it on none/plain.
	for _, w := range []string{"process", "gvisor", "microvm"} {
		if _, err := checkWalledSettings(NewArgs{Wall: w, Image: "debian:trixie"}); err != nil {
			t.Errorf("checkWalledSettings(wall=%s, image) unexpected error: %v", w, err)
		}
	}
	for _, w := range []string{"none", "plain"} {
		_, err := checkWalledSettings(NewArgs{Wall: w, Image: "debian:trixie"})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "image_wall" || pe.Hint == "" {
			t.Errorf("checkWalledSettings(wall=%s, image) = %#v, want image_wall with hint", w, err)
		}
	}
}
