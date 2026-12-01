package tui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRealBackendUsesInjectedStore(t *testing.T) {
	defaultRoot := t.TempDir()
	customRoot := t.TempDir()

	t.Setenv("HOME", defaultRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(defaultRoot, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(defaultRoot, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(defaultRoot, "cache"))

	defaultCfg := client.SettingsPath()
	if err := os.MkdirAll(filepath.Dir(defaultCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultCfg, []byte("[secrets]\nAPI_KEY = \"printf default-val\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	customStore := client.NewStore(client.Roots{
		HomeDir:   customRoot,
		ConfigDir: filepath.Join(customRoot, "config"),
		StateDir:  filepath.Join(customRoot, "state"),
		CacheDir:  filepath.Join(customRoot, "cache"),
	})
	if err := os.MkdirAll(filepath.Dir(customStore.SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customStore.SettingsPath(), []byte("[secrets]\nAPI_KEY = \"printf custom-val\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	be := realBackend{engine: engine.New(engine.Deps{Store: customStore})}
	h := client.Host{Name: "box", SSH: "me@box", Trusted: true, Secrets: []string{"API_KEY"}}

	got, err := be.Secrets(context.Background(), h)
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if string(got["API_KEY"]) != "custom-val" {
		t.Fatalf("Secrets = %q, want custom-val from injected Store", string(got["API_KEY"]))
	}

	gotSess, err := be.SessionSecrets(context.Background(), h, []string{"API_KEY"})
	if err != nil {
		t.Fatalf("SessionSecrets: %v", err)
	}
	if string(gotSess["API_KEY"]) != "custom-val" {
		t.Fatalf("SessionSecrets = %q, want custom-val from injected Store", string(gotSess["API_KEY"]))
	}

	be.Remember(map[string]client.HostList{
		"box": {Sessions: []client.Session{{ID: "aaaa1111", Name: "work"}}, At: time.Now().UTC()},
	})
	be.RememberLast("box", "aaaa1111", "work")
	mem := be.Memory()
	if mem.Last == nil || mem.Last.ID != "aaaa1111" || len(mem.Sessions["box"]) != 1 {
		t.Fatalf("injected Store Memory() = %+v", mem)
	}
	if defMem := client.LoadSessionCache(); defMem.Last != nil || len(defMem.Sessions) != 0 {
		t.Fatalf("process-default session cache was polluted: %+v", defMem)
	}

	if _, err := be.RememberSetup(context.Background(), "box", "/repo", true, "hash1"); err != nil {
		t.Fatalf("RememberSetup: %v", err)
	}
	if ans := be.SetupAnswers("box"); !ans.Trusted["/repo"] {
		t.Fatalf("injected Store SetupAnswers missing /repo: %+v", ans)
	}
	if defAns := client.LoadSetupAnswers("box"); defAns.Trusted["/repo"] {
		t.Fatal("process-default setup trust was polluted")
	}

	if _, err := be.RememberGrants(context.Background(), "box", "/repo", "ghash1", map[string]bool{"api.example.com": true}); err != nil {
		t.Fatalf("RememberGrants: %v", err)
	}
	if gans := be.GrantAnswers("box"); gans.Records["/repo"].Hash != "ghash1" {
		t.Fatalf("injected Store GrantAnswers missing /repo: %+v", gans)
	}
	if defGans := client.LoadGrantAnswers("box"); len(defGans.Records) != 0 {
		t.Fatalf("process-default grant trust was polluted: %+v", defGans)
	}
}

func TestConnSetDropUnadoptedIsBoundedAndRejectsDropped(t *testing.T) {
	be := newFakeBackend()
	cs := newConnSet()
	for range 50 {
		c := &fakeConn{be: be, done: make(chan struct{})}
		if !cs.addUnadopted(c) {
			t.Fatal("addUnadopted returned false")
		}
		cs.dropUnadopted()
		if cs.adopt(c) {
			t.Fatal("adopt accepted a dropped connection")
		}
	}
	cs.mu.Lock()
	connsN, unadoptedN, closingN := len(cs.conns), len(cs.unadopted), len(cs.closing)
	cs.mu.Unlock()
	if connsN != 0 || unadoptedN != 0 || closingN != 0 {
		t.Fatalf("connSet retained entries after dropUnadopted: conns=%d unadopted=%d closing=%d", connsN, unadoptedN, closingN)
	}
}
