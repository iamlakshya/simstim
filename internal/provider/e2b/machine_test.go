package e2b

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

func TestSessionMachineCreateStdinScriptAndDestroy(t *testing.T) {
	p, api, _ := testProvider(t)
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell token_command and stdin script")
	}
	ctx := context.Background()

	// Missing API key returns no_api_key so `new --machine e2b` can translate
	// it to machine_token.
	t.Setenv("E2B_API_KEY", "")
	_, err := p.Create(ctx, provider.Request{Name: "m-work"})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "no_api_key" {
		t.Fatalf("missing key err = %#v, want no_api_key", err)
	}

	// TokenCommand and custom Template pass through Create and into Machine.
	h, err := p.Create(ctx, provider.Request{
		Name:         "m-work",
		Template:     "tiny",
		TokenCommand: "printf '%s' " + testKey,
	})
	if err != nil {
		t.Fatalf("Create with token_command: %v", err)
	}
	if h.Machine == nil || h.Machine.Template != "tiny" || h.Machine.TokenCommand != "printf '%s' "+testKey {
		t.Fatalf("machine = %+v", h.Machine)
	}
	h.Machine.Session = "work"

	lc, err := p.Open(h)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tr, err := lc.Transport(ctx, false)
	if err != nil {
		t.Fatalf("Transport: %v", err)
	}

	// Simulate `sudo -n /bin/sh -s` over envd with a PATH shim for sudo so the
	// fake envd executes the stdin script without host root privileges.
	binDir := t.TempDir()
	sudoShim := filepath.Join(binDir, "sudo")
	if err := os.WriteFile(sudoShim, []byte("#!/bin/sh\nshift\nexec \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	script := "#!/bin/sh\nset -eu\necho __ROOT_STEP_DONE__\n"
	out, err := tr.Run(ctx, "sudo -n /bin/sh -s", strings.NewReader(script))
	if err != nil {
		t.Fatalf("envd Run(sudo -n /bin/sh -s): %v", err)
	}
	if !strings.Contains(string(out), "__ROOT_STEP_DONE__") {
		t.Fatalf("stdout = %q, want __ROOT_STEP_DONE__", string(out))
	}

	// Destroy marks the sandbox missing in the fake E2B API.
	if err := lc.Destroy(ctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	st, err := lc.Status(ctx)
	if err != nil || st != client.MachineMissing {
		t.Fatalf("Status after Destroy = %q, %v; want %q", st, err, client.MachineMissing)
	}

	var sawCreate, sawDelete bool
	for _, c := range api.Calls() {
		if c.Method == http.MethodPost && c.Path == "/v2/sandboxes" && c.Body["templateID"] == "tiny" {
			sawCreate = true
		}
		if c.Method == http.MethodDelete && c.Path == "/sandboxes/"+testID {
			sawDelete = true
		}
	}
	if !sawCreate || !sawDelete {
		t.Fatalf("expected create(tiny) and delete calls, got %+v", api.Calls())
	}
}
