package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestLsRememberListsUsesInvocationStore(t *testing.T) {
	_ = newTestHost(t)
	defStore := client.DefaultStore()

	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	h, err := client.FindHost("box")
	if err != nil {
		t.Fatal(err)
	}
	h.Name = "isobox"
	if err := isoStore.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(defStore.StateDir())

	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"ls", "isobox"})
	ctx := withIO(withApp(client.WithStore(context.Background(), isoStore), a), ios)
	if _, err := root.ExecuteContextC(ctx); err != nil {
		t.Fatalf("ls isobox: %v (err=%q)", err, errOut.String())
	}
	if _, ok := isoStore.LoadSessionCache().Sessions["isobox"]; !ok {
		t.Fatalf("expected isobox cached in isolated Store (%s)", isoStore.StateDir())
	}
	if _, ok := defStore.LoadSessionCache().Sessions["isobox"]; ok {
		t.Fatalf("isolated ls unexpectedly wrote to DefaultStore (%s)", defStore.StateDir())
	}
}
