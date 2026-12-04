package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestEvaluatePlaceDryRunUsesExplicitStoreForFactsImagesAndClock(t *testing.T) {
	const gib = int64(1 << 30)
	fixedNow := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)

	// Poison DefaultStore with an unrelated config/state dir so any bypass fails.
	globalCfg := t.TempDir()
	globalState := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", globalCfg)
	t.Setenv("XDG_STATE_HOME", globalState)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	rec := api.ImageRecord{
		Arch:           "amd64",
		Digest:         "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		PlatformDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		RootHash:       "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		DataBlocks:     16,
	}
	// Pin team-custom to "other" in DefaultStore so reading DefaultStore rejects "box".
	if err := DefaultStore().PinSavedImage("team-custom", "other", rec, true); err != nil {
		t.Fatalf("DefaultStore.PinSavedImage: %v", err)
	}

	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
		Now:       func() time.Time { return fixedNow },
	})
	// Pin team-custom to "box" inside st so reading st allows "box".
	if err := st.PinSavedImage("team-custom", "box", rec, true); err != nil {
		t.Fatalf("st.PinSavedImage: %v", err)
	}

	// Record an in-flight placement at fixedNow on box so Filter/Rank sees it
	// only when EvaluatePlaceDryRun uses st's placements and st.now().
	if _, err := st.ReservePlacement(context.Background(), "box", 6*gib); err != nil {
		t.Fatalf("ReservePlacement: %v", err)
	}

	req, err := BuildPlaceRequest(PlaceRequestOptions{
		Settings:  DefaultSettings(),
		WallFlag:  api.LevelGVisor,
		Agent:     "claude",
		Image:     "team-custom",
		Memory:    4 * gib,
		HasMemory: true,
		CPUs:      2,
		HasCPUs:   true,
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest: %v", err)
	}
	if req.Store != nil {
		t.Fatalf("expected BuildPlaceRequest to leave req.Store nil")
	}

	box := Host{Name: "box", WallFloor: api.LevelGVisor, SSH: "dev@box"}
	var gotFetchStore *Store
	res := EvaluatePlaceDryRun(context.Background(), st, []Host{box}, req, func(ctx context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
		gotFetchStore = explicitStoreFromContext(ctx)
		return map[string]FactsResult{
			"box": {
				Host: box, Awake: true, RTT: 5 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, Room: 8 * gib, DiskFree: 40 * gib},
			},
		}
	})

	if gotFetchStore != st {
		t.Fatalf("fetchFacts ctx store = %p, want %p", gotFetchStore, st)
	}
	// box has 8 GiB room minus 6 GiB reserved at fixedNow = 2 GiB < 4 GiB needed,
	// so box must be rejected when st's clock and placements are used.
	if len(res.Ranked) != 0 || len(res.Rejected) != 1 {
		t.Fatalf("with 6 GiB active reservation on 8 GiB box: ranked=%+v rejected=%+v", res.Ranked, res.Rejected)
	}

	// Advance clock past reservation TTL and verify box passes AND resolves
	// the host-scoped image pin from st (not poisoned DefaultStore).
	st2 := NewStore(Roots{
		ConfigDir: st.ConfigDir(),
		CacheDir:  st.CacheDir(),
		StateDir:  st.StateDir(),
		HomeDir:   st.HomeDir(),
		Now:       func() time.Time { return fixedNow.Add(10 * time.Minute) },
	})
	res2 := EvaluatePlaceDryRun(context.Background(), st2, []Host{box}, req, func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
		return map[string]FactsResult{
			"box": {
				Host: box, Awake: true, RTT: 5 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, Room: 8 * gib, DiskFree: 40 * gib},
			},
		}
	})
	if len(res2.Ranked) != 1 || res2.Ranked[0].Host.Name != "box" {
		t.Fatalf("after TTL with host-scoped image pin in st: ranked=%+v rejected=%+v", res2.Ranked, res2.Rejected)
	}
}

func TestResolveHostRouteUsesContextStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake ssh helper uses POSIX sh")
	}
	globalCfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", globalCfg)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})

	binDir := t.TempDir()
	fakeSSH := filepath.Join(binDir, "ssh")
	script := "#!/bin/sh\nprintf 'hostname 203.0.113.7\\nproxyjump bastion\\nproxycommand none\\n'\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx := WithStore(context.Background(), st)
	route, err := ResolveHostRoute(ctx, Host{Name: "my-vps", SSH: "dev@203.0.113.7"})
	if err != nil {
		t.Fatalf("ResolveHostRoute: %v", err)
	}
	if route.Kind != RouteJump || route.Via != "bastion" {
		t.Fatalf("route = %+v, want %q via bastion", route, RouteJump)
	}

	// Wrapper config must exist inside st.ConfigDir()/ssh, never globalCfg.
	sshEntries, err := os.ReadDir(filepath.Join(st.ConfigDir(), "ssh"))
	if err != nil || len(sshEntries) == 0 {
		t.Fatalf("expected SSH wrapper in scoped store: entries=%v err=%v", sshEntries, err)
	}
	if entries, err := os.ReadDir(globalCfg); err == nil && len(entries) != 0 {
		t.Fatalf("ResolveHostRoute leaked files into global XDG_CONFIG_HOME: %v", entries)
	}
}

func TestConnSessionOpsRespectConnStore(t *testing.T) {
	globalCfg := t.TempDir()
	globalState := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", globalCfg)
	t.Setenv("XDG_STATE_HOME", globalState)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	if err := os.WriteFile(st.SettingsPath(), []byte("[sessions]\nmemory_max = \"2G\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Poison DefaultStore with a different memory cap.
	if err := os.MkdirAll(DefaultStore().ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DefaultStore().SettingsPath(), []byte("[sessions]\nmemory_max = \"8G\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotNewArgs api.NewArgs
	conn := dialStubBridgeConn(t, "box", []string{api.FeatureEvents}, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpNew:
			if err := json.Unmarshal(req.Args, &gotNewArgs); err != nil {
				return nil, &proto.Error{Code: "bad_request", Message: err.Error()}
			}
			return Session{ID: "abcd2345", Agent: "shell"}, nil
		case api.OpDelete:
			return api.DeleteResult{Deleted: true}, nil
		case api.OpSessionFinish:
			return api.SessionFinishResult{Action: "removed"}, nil
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	conn.Store = st

	// Call NewSession with plain context.Background() (no store in ctx):
	// must read memory cap from conn.Store, not DefaultStore().
	if _, err := conn.NewSession(context.Background(), NewArgs{Agent: "shell", Wall: api.LevelNone}); err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	const wantMem = int64(2) << 30
	if gotNewArgs.MemoryMax != wantMem {
		t.Fatalf("NewSession MemoryMax = %d, want %d from conn.Store", gotNewArgs.MemoryMax, wantMem)
	}

	// Save copy-in records in BOTH st and DefaultStore for 3 sessions.
	spec := []string{"/tmp/a:/tmp/a"}
	for _, id := range []string{"abcd2345", "bcde2345", "cdef2345"} {
		if err := st.RememberCopyIn("box", id, spec); err != nil {
			t.Fatal(err)
		}
		if err := DefaultStore().RememberCopyIn("box", id, spec); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := conn.Delete(context.Background(), "abcd2345"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := conn.DeleteNamed(context.Background(), "bcde2345", "s2"); err != nil {
		t.Fatalf("DeleteNamed: %v", err)
	}
	if _, err := conn.FinishSession(context.Background(), "cdef2345"); err != nil {
		t.Fatalf("FinishSession: %v", err)
	}

	for _, id := range []string{"abcd2345", "bcde2345", "cdef2345"} {
		if got, err := st.SavedCopyIn("box", id); err != nil || len(got) != 0 {
			t.Fatalf("scoped store still has copy-in for %s: (%+v, %v)", id, got, err)
		}
		if got, err := DefaultStore().SavedCopyIn("box", id); err != nil || len(got) != 1 {
			t.Fatalf("DefaultStore copy-in for %s was mutated: (%+v, %v)", id, got, err)
		}
	}
}

func TestStoreRemotePathUsesStoreHomeDir(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	homeA := filepath.Join(base, "user-a")
	homeB := filepath.Join(base, "user-b")
	st := NewStore(Roots{HomeDir: homeA})
	if got := st.RemotePath(homeA); got != "~" {
		t.Fatalf("RemotePath(home) = %q, want ~", got)
	}
	if got := st.RemotePath(homeA + "/src/app"); got != "~/src/app" {
		t.Fatalf("RemotePath(sub) = %q, want ~/src/app", got)
	}
	if got := st.RemotePath(homeB + "/src/app"); got != homeB+"/src/app" {
		t.Fatalf("RemotePath(other) = %q, want unchanged", got)
	}
}
