package client

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestConnNewSessionAutoDetectsRepoOriginAndAppliesRepoLayer(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))

	cfgPath := settingsPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `
[repos."github.com/acme/demo".network]
unknown = "ask"
allow = ["repo-layer.example"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	conn := &Conn{
		Host:     Host{Name: "box"},
		Features: []string{api.FeaturePolicy},
		stdin:    inW,
		w:        proto.NewWriter(inW),
		pending:  map[uint64]chan proto.Response{},
		stream:   make(chan proto.Frame, 16),
		done:     make(chan struct{}),
	}

	var (
		gotRepoInfoDir string
		gotNewArgs     NewArgs
	)
	go func() {
		defer outW.Close()
		r := bufio.NewReader(inR)
		w := proto.NewWriter(outW)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if err := json.Unmarshal(f.Payload, &req); err != nil {
				return
			}
			switch req.Op {
			case "repo.info":
				var ra api.RepoInfoArgs
				_ = json.Unmarshal(req.Args, &ra)
				gotRepoInfoDir = ra.Dir
				res, _ := json.Marshal(api.RepoInfo{
					Root:   "/home/dev/src/demo",
					Main:   "/home/dev/src/demo",
					Branch: "main",
					Origin: "github.com/acme/demo",
				})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "new":
				_ = json.Unmarshal(req.Args, &gotNewArgs)
				res, _ := json.Marshal(Session{ID: "repo2345", Name: "demo", Agent: "shell"})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			default:
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					Error: &proto.Error{Code: "unknown_op", Message: "unexpected op " + req.Op},
				})
			}
		}
	}()
	go conn.readLoop(bufio.NewReader(outR))
	t.Cleanup(func() {
		_ = inW.Close()
		<-conn.done
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := conn.NewSession(ctx, NewArgs{
		Agent: "shell",
		Cwd:   "~/src/demo",
		Wall:  "process",
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if sess.ID != "repo2345" {
		t.Fatalf("sess.ID = %q, want repo2345", sess.ID)
	}
	if gotRepoInfoDir != "~/src/demo" {
		t.Fatalf("repo.info dir = %q, want ~/src/demo", gotRepoInfoDir)
	}
	if gotNewArgs.Repo != "github.com/acme/demo" {
		t.Fatalf("NewArgs.Repo = %q, want github.com/acme/demo", gotNewArgs.Repo)
	}
	if gotNewArgs.NetworkUnknown != "ask" {
		t.Fatalf("NewArgs.NetworkUnknown = %q, want ask from [repos] layer", gotNewArgs.NetworkUnknown)
	}
	if !slices.Contains(gotNewArgs.NetworkAllow, "repo-layer.example") {
		t.Fatalf("NewArgs.NetworkAllow = %v, missing repo-layer.example from [repos] layer", gotNewArgs.NetworkAllow)
	}
}

func TestDefaultPolicyPresetOpenAndLANLayer(t *testing.T) {
	def := DefaultSettings()
	if def.Sandbox.Preset != "open" {
		t.Fatalf("DefaultSettings().Sandbox.Preset = %q, want open", def.Sandbox.Preset)
	}
	if def.Network.LAN == nil || !*def.Network.LAN {
		t.Fatalf("DefaultSettings().Network.LAN = %v, want true", def.Network.LAN)
	}

	// Repo or profile layer can narrow sandbox.preset and set network.lan = false.
	lanFalse := false
	s := DefaultSettings()
	s.Repos = map[string]PolicyLayer{
		"github.com/acme/demo": {
			Network: PolicyNetwork{LAN: &lanFalse},
		},
	}
	s.Profiles = map[string]PolicyLayer{
		"strict": {
			Sandbox: PolicySandbox{Preset: "balanced"},
		},
	}
	got, err := applyPolicyLayers(NewArgs{Repo: "github.com/acme/demo", Profile: "strict"}, s)
	if err != nil {
		t.Fatalf("applyPolicyLayers: %v", err)
	}
	if got.Preset != "balanced" {
		t.Errorf("Preset = %q, want balanced", got.Preset)
	}
	if got.NetworkLAN == nil || *got.NetworkLAN {
		t.Errorf("NetworkLAN = %v, want false", got.NetworkLAN)
	}
}
