package bundle

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
)

func readBundleArchive(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", path, err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", hdr.Name, err)
		}
		out[hdr.Name] = string(data)
	}
	return out
}

func TestWriteUsesExplicitStoreForConfigDebugAndSecrets(t *testing.T) {
	// Point process-wide defaults to a separate empty home with different data.
	defaultHome := t.TempDir()
	t.Setenv("HOME", defaultHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(defaultHome, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(defaultHome, ".local", "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(defaultHome, ".cache"))
	if err := os.MkdirAll(client.DebugDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(client.DebugDir(), "client-20260101-000000-2.jsonl"), []byte(`{"t":1,"ev":"default_only","cat":""}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build an explicit Store with its own hosts.toml, config.toml secret, and debug log.
	storeRoot := t.TempDir()
	st := client.NewStore(client.Roots{
		HomeDir:   storeRoot,
		ConfigDir: filepath.Join(storeRoot, "cfg"),
		StateDir:  filepath.Join(storeRoot, "state"),
		CacheDir:  filepath.Join(storeRoot, "cache"),
	})
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(st.DebugDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	const secretVal = "STORE_ONLY_TOP_SECRET_987654"
	const savedHost = "store-only-box.internal"
	if err := os.WriteFile(st.SettingsPath(), []byte("[secrets]\nMY_TOKEN = \"printf %s "+secretVal+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveHosts(context.Background(), []client.Host{{Name: savedHost, SSH: savedHost}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.DebugDir(), "client-20260101-000000-1.jsonl"),
		[]byte(`{"t":1,"ev":"store_marker","cat":"","msg":"host=`+savedHost+` tok=`+secretVal+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const prov = "bundle-explicit-store-prov"
	tr := &clienttest.Transport{
		Features: []string{"debug"},
		Answers: map[string]any{
			"doctor":        client.HostInfo{Hostname: "remote-box", User: "dev"},
			"sessions":      []client.Session{{ID: "abcd2345", Name: "work", Secrets: []string{"MY_TOKEN"}}},
			"debug.collect": api.DebugCollected{Home: "/home/dev"},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	client.RegisterProvider(prov, func(client.Host) (client.Lifecycle, error) { return m, nil })
	h := client.Host{Name: "remote-box", Machine: &client.Machine{Provider: prov, ID: "m-store"}}

	outDir := t.TempDir()
	res, err := Write(context.Background(), Options{Host: &h, Dir: outDir, Store: st})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	files := readBundleArchive(t, res.Path)
	if _, leaked := files["laptop/client-20260101-000000-2.jsonl"]; leaked {
		t.Fatalf("bundle included debug file from DefaultStore instead of Options.Store")
	}
	storeLog, ok := files["laptop/client-20260101-000000-1.jsonl"]
	if !ok {
		t.Fatalf("bundle missing debug file from Options.Store; got files=%v", res.Files)
	}
	if strings.Contains(storeLog, secretVal) {
		t.Fatalf("bundle did not redact secret from Options.Store config.toml: %q", storeLog)
	}
	if strings.Contains(storeLog, savedHost) {
		t.Fatalf("bundle did not scrub saved host from Options.Store hosts.toml: %q", storeLog)
	}
}
