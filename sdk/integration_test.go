package sdk_test

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/stdioapi"
	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

type fakeProvider struct {
	destroyed []string
}

func (p *fakeProvider) Name() string { return "fakeprov" }
func (p *fakeProvider) Create(_ context.Context, _ provider.Request) (client.Host, error) {
	return client.Host{}, errors.New("unused")
}
func (p *fakeProvider) Open(h client.Host) (client.Lifecycle, error) {
	return fakeLifecycle{host: h.Name, p: p}, nil
}

type fakeLifecycle struct {
	host string
	p    *fakeProvider
}

func (l fakeLifecycle) Status(context.Context) (string, error) { return client.MachineStopped, nil }
func (l fakeLifecycle) Start(context.Context) error            { return nil }
func (l fakeLifecycle) Stop(context.Context) error             { return nil }
func (l fakeLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return nil, errors.New("unused")
}
func (l fakeLifecycle) Destroy(context.Context) error {
	l.p.destroyed = append(l.p.destroyed, l.host)
	return nil
}

func isolatedRoots(t *testing.T) client.Roots {
	t.Helper()
	base := t.TempDir()
	return client.Roots{
		ConfigDir:  filepath.Join(base, "config"),
		CacheDir:   filepath.Join(base, "cache"),
		StateDir:   filepath.Join(base, "state"),
		HomeDir:    filepath.Join(base, "home"),
		RuntimeDir: filepath.Join(base, "run"),
	}
}

func TestSDKAgainstRealStdioAPIServer(t *testing.T) {
	store := client.NewStore(isolatedRoots(t))
	if err := store.SaveHosts(context.Background(), []client.Host{{
		Name:    "box",
		SSH:     "user@box.example",
		Machine: &client.Machine{Provider: "fakeprov", ID: "m1"},
	}}); err != nil {
		t.Fatalf("SaveHosts: %v", err)
	}
	prov := &fakeProvider{}
	eng := engine.New(engine.Deps{Store: store, Providers: []provider.Provider{prov}})
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")

	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	var srvErr error
	go func() {
		defer close(srvDone)
		defer func() { _ = sToCW.Close() }()
		srvErr = srv.Serve(srvCtx, cToSR, sToCW)
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		srvCancel()
		<-srvDone
	})

	ctx := context.Background()

	disc, err := cl.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if disc.Version != "0.2.0-test" || disc.APILevel < 1 || !disc.Experimental {
		t.Fatalf("unexpected Discover result: %+v", disc)
	}
	for _, want := range []string{"api.discover", "hosts.list", "hosts.remove", "sessions.list", "sessions.show", "sessions.peek", "sessions.start", "sessions.send", "sessions.stop", "events.watch", "events.unwatch"} {
		ok, err := cl.HasMethod(ctx, want)
		if err != nil || !ok {
			t.Fatalf("HasMethod(%q) = (%v, %v), want true", want, ok, err)
		}
	}

	hostsRes, err := cl.ListHosts(ctx)
	if err != nil || len(hostsRes.Hosts) != 1 || hostsRes.Hosts[0].Name != "box" {
		t.Fatalf("ListHosts = (%+v, %v), want [box]", hostsRes, err)
	}

	// Live events.watch + clean unwatch while box is registered (does not wake stopped hosts).
	stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}
	if stream.SubscriptionID() == "" {
		t.Fatal("WatchEvents returned empty SubscriptionID")
	}
	if err := stream.Close(ctx); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}

	// Destructive remove without confirm must yield structured needs_answer.
	_, err = cl.RemoveHost(ctx, sdk.RemoveHostOptions{
		APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box", Destroy: true},
	})
	re, ok := sdk.AsRPCError(err)
	if !ok || !re.IsNeedsAnswer() || re.ExitCode() != 4 {
		t.Fatalf("RemoveHost(Destroy:true) err = %v, want needs_answer exit 4", err)
	}
	na, ok := re.NeedsAnswer()
	if !ok || na.Field != "confirm" || na.Target != "box" {
		t.Fatalf("NeedsAnswer() = (%+v, %v), want field=confirm target=box", na, ok)
	}

	// Retry with the confirmation field returned by NeedsAnswer.
	rmRes, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
		APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box", Destroy: true, Confirm: na.Target},
	})
	if err != nil || rmRes.Host != "box" || rmRes.Action != "destroyed" {
		t.Fatalf("RemoveHost(destroy+confirm) = (%+v, %v)", rmRes, err)
	}
	if len(prov.destroyed) != 1 || prov.destroyed[0] != "box" {
		t.Fatalf("destroyed machines = %v, want [box]", prov.destroyed)
	}
	hostsRes, err = cl.ListHosts(ctx)
	if err != nil || len(hostsRes.Hosts) != 0 {
		t.Fatalf("ListHosts after forget = (%+v, %v), want empty", hostsRes, err)
	}

	// Listing sessions with zero hosts succeeds cleanly.
	sessList, err := cl.ListSessions(ctx, sdk.ListSessionsOptions{})
	if err != nil || len(sessList.Hosts) != 0 {
		t.Fatalf("ListSessions = (%+v, %v), want empty", sessList, err)
	}

	// Unknown session returns structured domain error.
	_, err = cl.ShowSession(ctx, sdk.ShowSessionOptions{Session: "missing/nope"})
	re, ok = sdk.AsRPCError(err)
	if !ok || re.Code != sdk.CodeDomainError || re.TryHint() == "" {
		t.Fatalf("ShowSession missing err = %v, want domain error with Try hint", err)
	}

	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-srvDone:
		if srvErr != nil {
			t.Fatalf("stdioapi.Server exited with error: %v", srvErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stdioapi.Server did not exit after client Close")
	}
}

func TestSDKOpenRealBinary(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	binName := "client-under-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	build := exec.Command("go", "build", "-o", binPath, ".")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build client: %v\n%s", err, string(out))
	}

	xdg := t.TempDir()
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(xdg, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(xdg, "cache"),
		"XDG_STATE_HOME=" + filepath.Join(xdg, "state"),
		"XDG_DATA_HOME=" + filepath.Join(xdg, "data"),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cl, err := sdk.Open(ctx, sdk.Options{
		Binary: binPath,
		Env:    env,
	})
	if err != nil {
		t.Fatalf("sdk.Open: %v", err)
	}
	defer func() { _ = cl.Close() }()

	disc, err := cl.Discover(ctx)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if disc.APILevel < 1 || len(disc.Methods) == 0 {
		t.Fatalf("unexpected Discover result: %+v", disc)
	}
	hosts, err := cl.ListHosts(ctx)
	if err != nil || len(hosts.Hosts) != 0 {
		t.Fatalf("ListHosts = (%+v, %v), want empty", hosts, err)
	}
	sessions, err := cl.ListSessions(ctx, sdk.ListSessionsOptions{})
	if err != nil || len(sessions.Hosts) != 0 {
		t.Fatalf("ListSessions = (%+v, %v), want empty", sessions, err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSDKExternalModuleImport(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	goModBytes, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	var modPath, jsonschemaVer string
	for line := range strings.SplitSeq(string(goModBytes), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "module ") {
			modPath = strings.TrimSpace(strings.TrimPrefix(trimmed, "module "))
		}
		if fields := strings.Fields(trimmed); len(fields) >= 2 && fields[0] == "github.com/google/jsonschema-go" {
			jsonschemaVer = fields[1]
		}
	}
	if modPath == "" || jsonschemaVer == "" {
		t.Fatalf("could not parse module path (%q) or jsonschema-go version (%q) from go.mod", modPath, jsonschemaVer)
	}

	extDir := t.TempDir()
	extGoMod := "module example.com/sdkconsumer\n\ngo 1.27.0\n\nrequire (\n\t" + modPath + " v0.0.0\n\tgithub.com/google/jsonschema-go " + jsonschemaVer + " // indirect\n)\n\nreplace " + modPath + " => " + filepath.ToSlash(repoRoot) + "\n"
	if err := os.WriteFile(filepath.Join(extDir, "go.mod"), []byte(extGoMod), 0o600); err != nil {
		t.Fatalf("write external go.mod: %v", err)
	}
	goSumBytes, err := os.ReadFile(filepath.Join(repoRoot, "go.sum"))
	if err != nil {
		t.Fatalf("read go.sum: %v", err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "go.sum"), goSumBytes, 0o600); err != nil {
		t.Fatalf("write external go.sum: %v", err)
	}
	extMain := `package main

import (
	"context"

	"` + modPath + `/schema"
	"` + modPath + `/sdk"
)

func main() {
	var (
		_ schema.APIDiscoverResult
		_ schema.Host
		_ schema.Session
		_ schema.Event
		_ schema.NeedsAnswerData
		_ sdk.StartSessionOptions
		_ = sdk.AsRPCError
	)
	cl, err := sdk.Open(context.Background(), sdk.Options{})
	if err != nil {
		return
	}
	_, _ = cl.HasMethod(context.Background(), "sessions.list")
	_ = cl.Close()
}
`
	if err := os.WriteFile(filepath.Join(extDir, "main.go"), []byte(extMain), 0o600); err != nil {
		t.Fatalf("write external main.go: %v", err)
	}

	build := exec.Command("go", "build", "-o", filepath.Join(extDir, "consumer"), ".")
	build.Dir = extDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("external module importing sdk and schema failed to compile: %v\n%s", err, string(out))
	}
}
