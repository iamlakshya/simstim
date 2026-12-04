package tui

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRealBackendUsesInjectedStoreForSSHConfigRouteAndBundle(t *testing.T) {
	defaultHome := t.TempDir()
	t.Setenv("HOME", defaultHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(defaultHome, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(defaultHome, ".local", "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(defaultHome, ".cache"))
	if err := os.MkdirAll(filepath.Join(defaultHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultHome, ".ssh", "config"), []byte("Host default-only\n  HostName 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	storeRoot := t.TempDir()
	st := client.NewStore(client.Roots{
		HomeDir:   storeRoot,
		ConfigDir: filepath.Join(storeRoot, "cfg"),
		StateDir:  filepath.Join(storeRoot, "state"),
		CacheDir:  filepath.Join(storeRoot, "cache"),
	})
	if err := os.MkdirAll(filepath.Join(storeRoot, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeRoot, ".ssh", "config"), []byte("Host injected-box\n  HostName 203.0.113.10\n  ProxyJump bastion-injected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(st.DebugDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.DebugDir(), "client-20260101-000000-1.jsonl"), []byte(`{"t":1,"ev":"tui_store","cat":""}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Deps{Store: st})
	be := realBackend{engine: eng}

	// 1. SSHConfigHosts reads from the injected Store's HomeDir, not HOME.
	sshHosts := be.SSHConfigHosts()
	if !slices.Contains(sshHosts, "injected-box") || slices.Contains(sshHosts, "default-only") {
		t.Fatalf("SSHConfigHosts() = %v, want injected-box only", sshHosts)
	}

	// 2. HostRoute resolves against the injected Store's SSH config & writes wrapper in st.ConfigDir().
	if _, err := exec.LookPath("ssh"); err == nil {
		route := be.HostRoute(context.Background(), client.Host{Name: "injected-box", SSH: "injected-box"})
		if route != "jump via bastion-injected" {
			t.Fatalf("HostRoute = %q, want %q", route, "jump via bastion-injected")
		}
		if _, err := os.Stat(st.WrapperConfigPath(client.Host{Name: "injected-box"})); err != nil {
			t.Fatalf("expected wrapper under injected store: %v", err)
		}
		if _, err := os.Stat(client.DefaultStore().WrapperConfigPath(client.Host{Name: "injected-box"})); !os.IsNotExist(err) {
			t.Fatalf("HostRoute unexpectedly wrote wrapper under DefaultStore: err=%v", err)
		}
	}

	// 3. Bundle passes the injected Store and collects its debug file.
	const prov = "tui-backend-bundle-store-prov"
	tr := &clienttest.Transport{
		Features: []string{"debug"},
		Answers: map[string]any{
			"doctor":        client.HostInfo{Hostname: "bundle-host", User: "dev"},
			"sessions":      []client.Session{},
			"debug.collect": api.DebugCollected{Home: "/home/dev"},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	client.RegisterProvider(prov, func(client.Host) (client.Lifecycle, error) { return m, nil })
	h := client.Host{Name: "bundle-host", Machine: &client.Machine{Provider: prov, ID: "m-tui"}}

	outDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(outDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	res, err := be.Bundle(context.Background(), h, "")
	if err != nil {
		t.Fatalf("be.Bundle: %v", err)
	}
	found := false
	for _, f := range res.Files {
		if f.Name == "laptop/client-20260101-000000-1.jsonl" {
			found = true
		}
	}
	if !found {
		t.Fatalf("be.Bundle did not include injected store debug file; files=%+v", res.Files)
	}
}
