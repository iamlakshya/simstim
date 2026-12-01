package grant

import (
	"bytes"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestBuildEgressTOMLValidTOMLWithControlCharsAndStrictDecode(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	cmdWithCtrl := "/usr/local/bin/judge\a\v\x1b--strict"

	pol, err := Merge([]api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "balanced", PackageManagers: "strict"},
			Network: &api.LayerNetwork{
				Allow:         []string{"api.example.com"},
				Deny:          []string{"evil.example.com"},
				Push:          []string{"github.com/acme/app"},
				LAN:           boolP(false),
				Unknown:       "classify",
				Hold:          "15s",
				AskOpen:       "2m",
				MinReleaseAge: "7d",
				UploadBudget:  "16M",
				ModelTools:    map[string][]string{"api.anthropic.com": {"web_search"}},
			},
			Classifier: &api.LayerClassifier{
				Judge:      "command",
				Command:    cmdWithCtrl,
				Unsure:     "deny",
				MaxScope:   "once",
				Timeout:    "6s",
				Rate:       intP(10),
				RDAP:       boolP(true),
				Popularity: "off",
			},
			Lock: &api.Lock{
				Deny: []string{"locked.example.com"},
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	raw := BuildEgressTOML(pol, "sess\a1", "claude")

	var decoded struct {
		Session string `toml:"session"`
		Agent   string `toml:"agent"`
		Sandbox struct {
			Preset          string `toml:"preset"`
			PackageManagers string `toml:"package_managers"`
		} `toml:"sandbox"`
		Network struct {
			Allow         []string            `toml:"allow"`
			Deny          []string            `toml:"deny"`
			Push          []string            `toml:"push"`
			LAN           *bool               `toml:"lan"`
			Unknown       string              `toml:"unknown"`
			Hold          string              `toml:"hold"`
			AskOpen       string              `toml:"ask_open"`
			MinReleaseAge string              `toml:"min_release_age"`
			ModelBudget   int64               `toml:"model_budget"`
			UploadBudget  string              `toml:"upload_budget"`
			ModelTools    map[string][]string `toml:"model_tools"`
		} `toml:"network"`
		Classifier api.ClassifierConfig `toml:"classifier"`
		Lock       struct {
			Deny    []string `toml:"deny"`
			Network struct {
				Deny []string `toml:"deny"`
			} `toml:"network"`
		} `toml:"lock"`
	}

	dec := toml.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("BuildEgressTOML emitted invalid TOML: %v\n%s", err, raw)
	}
	if decoded.Session != "sess\a1" {
		t.Errorf("session = %q, want %q", decoded.Session, "sess\a1")
	}
	if decoded.Classifier.Command != cmdWithCtrl {
		t.Errorf("classifier.command = %q, want %q", decoded.Classifier.Command, cmdWithCtrl)
	}
	if len(decoded.Lock.Network.Deny) != 1 || decoded.Lock.Network.Deny[0] != "locked.example.com" {
		t.Errorf("lock.network.deny = %v, want [locked.example.com]", decoded.Lock.Network.Deny)
	}
	if got := decoded.Network.ModelTools["api.anthropic.com"]; len(got) != 1 || got[0] != "web_search" {
		t.Errorf("network.model_tools = %+v", decoded.Network.ModelTools)
	}
}
