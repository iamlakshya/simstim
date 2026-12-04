package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func newTestPolicyEngine(t *testing.T) (*Engine, *client.Store) {
	t.Helper()
	root := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(root, "config"),
		StateDir:  filepath.Join(root, "state"),
		CacheDir:  filepath.Join(root, "cache"),
	})
	return New(Deps{Store: st}), st
}

func TestEngineApplyLockdownSerializesPendingClearsAndBoundsConcurrency(t *testing.T) {
	eng, st := newTestPolicyEngine(t)
	ctx := context.Background()

	// Seed 16 hosts with stale pending lockdown=false entries.
	hostNames := make([]string, 16)
	for i := range hostNames {
		hostNames[i] = "box-" + string(rune('a'+i))
	}
	f := false
	if err := st.MarkPolicyPending(ctx, hostNames, false, &f); err != nil {
		t.Fatalf("MarkPolicyPending seed: %v", err)
	}

	var cur, peak atomic.Int32
	targets := make([]LockdownTarget, len(hostNames))
	for i, name := range hostNames {
		targets[i] = LockdownTarget{
			Name: name,
			Apply: func(context.Context, bool) (api.PolicyLockdownResult, error) {
				n := cur.Add(1)
				for {
					p := peak.Load()
					if n <= p || peak.CompareAndSwap(p, n) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				cur.Add(-1)
				return api.PolicyLockdownResult{Updated: []string{"s1"}}, nil
			},
		}
	}

	res, err := eng.ApplyLockdown(ctx, targets, true)
	if err != nil {
		t.Fatalf("ApplyLockdown: %v", err)
	}
	if res.PersistErr != nil {
		t.Fatalf("PersistErr = %v, want nil", res.PersistErr)
	}
	if res.Updated != len(hostNames) {
		t.Fatalf("Updated = %d, want %d", res.Updated, len(hostNames))
	}
	if peak.Load() > maxPolicyLockdownConcurrency {
		t.Fatalf("peak concurrency = %d, want <= %d", peak.Load(), maxPolicyLockdownConcurrency)
	}
	if !st.LaptopLockdownEnabled("") {
		t.Fatal("laptop lockdown not persisted in injected store")
	}
	if pf, err := st.LoadPolicyPending(); err != nil || len(pf.Hosts) != 0 {
		t.Fatalf("stale pending entries survived: %+v err=%v", pf.Hosts, err)
	}
}

func TestEngineApplyLockdownSurfacesPendingPersistError(t *testing.T) {
	eng, st := newTestPolicyEngine(t)
	ctx := context.Background()

	// Make policy-pending.json a directory so writing it fails.
	if err := os.MkdirAll(st.PolicyPendingPath(), 0o700); err != nil {
		t.Fatalf("mkdir pending path: %v", err)
	}

	res, err := eng.ApplyLockdown(ctx, []LockdownTarget{{Name: "offline-box"}}, true)
	if err != nil {
		t.Fatalf("ApplyLockdown err = %v, want nil with PersistErr set", err)
	}
	if len(res.Unreached) != 1 || res.Unreached[0] != "offline-box" {
		t.Fatalf("Unreached = %v, want [offline-box]", res.Unreached)
	}
	if res.PersistErr == nil {
		t.Fatal("PersistErr = nil, want non-nil error when policy-pending.json cannot be written")
	}
}

func TestEngineAddConfigPolicyRuleEnforcesLockAndUsesStore(t *testing.T) {
	eng, st := newTestPolicyEngine(t)
	ctx := context.Background()

	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	cfg := "[lock]\ndeny = [\"blocked.example.com\"]\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	// Widening a locked host must be refused.
	_, err := eng.AddConfigPolicyRule(ctx, AddConfigPolicyRuleRequest{
		LayerKind: "repo",
		LayerName: "github.com/acme/app",
		Action:    "allow",
		Door:      api.DefaultPolicyDoor,
		Target:    "blocked.example.com",
	})
	if err == nil {
		t.Fatal("AddConfigPolicyRule succeeded despite [lock] deny")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "lock") {
		t.Fatalf("AddConfigPolicyRule err = %v, want lock refusal", err)
	}

	// Non-locked host writes cleanly into the injected store.
	res, err := eng.AddConfigPolicyRule(ctx, AddConfigPolicyRuleRequest{
		LayerKind: "repo",
		LayerName: "github.com/acme/app",
		Action:    "allow",
		Door:      api.DefaultPolicyDoor,
		Target:    "api.example.com",
	})
	if err != nil {
		t.Fatalf("AddConfigPolicyRule allowed host: %v", err)
	}
	if res.RuleID == "" || !res.Added {
		t.Fatalf("res = %+v, want added rule ID", res)
	}
	raw, err := os.ReadFile(st.SettingsPath())
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	if !strings.Contains(string(raw), "api.example.com") {
		t.Fatalf("config.toml missing added rule:\n%s", raw)
	}
}

func TestEngineApplyLockdownToHostsScopesSingleHostAndSurfacesPersistErr(t *testing.T) {
	eng, st := newTestPolicyEngine(t)
	ctx := context.Background()

	// Scoped host lockdown via applyLockdown updates only that host in laptop lockdown.json.
	res, err := eng.applyLockdown(ctx, "box-a", []LockdownTarget{{
		Name: "box-a",
		Apply: func(context.Context, bool) (api.PolicyLockdownResult, error) {
			return api.PolicyLockdownResult{Updated: []string{"s1"}}, nil
		},
	}}, true)
	if err != nil {
		t.Fatalf("applyLockdown scoped: %v", err)
	}
	if !res.Enabled || res.Updated != 1 || len(res.Hosts) != 1 || res.Hosts[0].Host != "box-a" {
		t.Fatalf("scoped LockdownResult = %+v", res)
	}
	if !st.LaptopLockdownEnabled("box-a") || st.LaptopLockdownEnabled("box-b") {
		t.Fatal("scoped lockdown leaked to unrelated host")
	}

	// Make policy-pending.json a directory so ApplyLockdownToHosts surfaces persist error.
	if err := os.MkdirAll(st.PolicyPendingPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := eng.ApplyLockdownToHosts(ctx, []client.Host{{Name: "box-a", SSH: "127.0.0.1"}}, "box-a", true)
	if err == nil {
		t.Fatalf("ApplyLockdownToHosts returned nil err despite pending-file EISDIR: %+v", out)
	}
	if len(out.Unreached) != 1 || out.Unreached[0] != "box-a" {
		t.Fatalf("Unreached = %v, want [box-a]", out.Unreached)
	}
}
