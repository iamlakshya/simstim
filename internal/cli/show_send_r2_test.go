package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestShowJSONSkipsPolicyDriftAndWarnsOnCorruptImageIndexInTextMode(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")

	// Start a real session, then inject a Wall record with an Image so text-mode
	// show consults images.lock and JSON-mode show skips local drift checks.
	id := api.NewSessionID()
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "img-sess",
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       "/work/app",
		CreatedAt: time.Now().UTC().Add(-time.Hour),
		Status:    host.Status{State: host.StateStopped, Since: time.Now().UTC()},
		Wall: &host.WallRecord{
			Level:    api.LevelProcess,
			Driver:   "process",
			ImageRef: "devtools",
		},
		Image: &host.ManifestImage{Ref: "devtools", Digest: "sha256:abc"},
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(sessDir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}

	// Write corrupt config.toml and corrupt images.lock.
	if err := os.WriteFile(client.SettingsPath(), []byte("not = [valid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.DefaultStore().ImagesLockPath(), []byte("not = [valid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// show --json must not run local policy drift checks or emit policy_drift_failed.
	out, errOut, code := mainRun(t, "show", "box/"+id, "--json")
	if code != 0 {
		t.Fatalf("show --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "policy_drift_failed") || strings.Contains(errOut, "images_lock_failed") {
		t.Fatalf("show --json unexpectedly ran text-only checks:\n%s", errOut)
	}

	// Text show must surface corrupt images.lock via images_lock_failed warning.
	out, errOut, code = mainRun(t, "show", "box/"+id)
	if code != 0 {
		t.Fatalf("show text failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "could not read images.lock") {
		t.Fatalf("show text missing images_lock_failed warning on stderr:\n%s", errOut)
	}
}

func TestShowJSONScreenIncludesBothPolicyAndScreen(t *testing.T) {
	// Exercise ShowSession -> show --screen --json path through Engine with a
	// pre-opened connection carrying both peek and policy features.
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()})
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)

	conn := &fakeShowPolicyPeekConn{
		peekData: []byte("prompt> ready\n"),
		peekCols: 80,
		peekRows: 24,
		policy: api.PolicySnapshot{
			Preset: "locked",
			Rules:  []api.PolicyRule{{Action: "allow", Target: "api.anthropic.com:443", Layer: "preset"}},
		},
	}
	h := client.Host{Name: "box"}
	sess := client.Session{
		ID:    "abcd2345",
		Name:  "walled-ci",
		State: api.StateWorking,
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess, Driver: "process", Preset: "locked"},
	}

	res, err := a.engine.ShowSession(context.Background(), engine.ShowSessionRequest{
		IncludeScreen: true,
		Host:          &h,
		Conn:          conn,
		Target:        &sess,
	})
	if err != nil {
		t.Fatalf("ShowSession(IncludeScreen): %v", err)
	}
	var out bytes.Buffer
	cmd := showCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &bytes.Buffer{}}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), a))
	if err := printJSONCmd(cmd, res.ToSchema()); err != nil {
		t.Fatalf("printJSONCmd: %v", err)
	}

	var decoded schema.Session
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if decoded.Policy == nil || decoded.Policy.Preset != "locked" {
		t.Fatalf("show --json --screen dropped policy: %+v", decoded.Policy)
	}
	if len(decoded.Screen) == 0 || decoded.Screen[0] != "prompt> ready" {
		t.Fatalf("show --json --screen missing screen: %q", decoded.Screen)
	}
}

type fakeShowPolicyPeekConn struct {
	peekData []byte
	peekCols int
	peekRows int
	policy   api.PolicySnapshot
}

func (c *fakeShowPolicyPeekConn) Close() {}
func (c *fakeShowPolicyPeekConn) HasFeature(f string) bool {
	return f == "peek" || f == api.FeaturePolicy
}
func (c *fakeShowPolicyPeekConn) NewSession(context.Context, client.NewArgs) (*client.Session, error) {
	return nil, errors.New("unused")
}
func (c *fakeShowPolicyPeekConn) Peek(context.Context, string, int) ([]byte, int, int, error) {
	return c.peekData, c.peekCols, c.peekRows, nil
}
func (c *fakeShowPolicyPeekConn) PolicyList(context.Context, string) (api.PolicySnapshot, error) {
	return c.policy, nil
}

func TestSendTimeoutWithoutWaitGuardsLeadingDashText(t *testing.T) {
	got, code := lineErr(t, "send", "--timeout", "5m", "--", "box/abcd2345", "--status")
	if code != 2 {
		t.Fatalf("send --timeout with leading-dash text exit = %d, want 2\n%s", code, got)
	}
	want := brand.Name + " send box/abcd2345 <text> --wait idle --timeout 10m"
	if !strings.Contains(got, want) {
		t.Fatalf("send leading-dash hint = %q, want %q", got, want)
	}
	if strings.Contains(got, "'--status'") || strings.Contains(got, " --status ") {
		t.Fatalf("send hint repeated leading-dash text unguarded:\n%s", got)
	}
}
