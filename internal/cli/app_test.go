package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
)

// TestNoInitInCLI enforces decision 0066 finding 10: production files in
// internal/cli must wire providers and hooks from the composition root instead
// of using init().
func TestNoInitInCLI(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s:%d defines func init(); wire dependencies in the composition root (app.go) instead", name, fset.Position(fn.Pos()).Line)
			}
		}
	}
}

func TestAppCompositionRootWiresStoreProvidersAndHooks(t *testing.T) {
	root := t.TempDir()
	store := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(root, "cfg"),
		CacheDir:  filepath.Join(root, "cache"),
		StateDir:  filepath.Join(root, "state"),
		HomeDir:   filepath.Join(root, "home"),
	})
	tr := &clienttest.Transport{}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	custom := fakeNamedProvider{
		name: "isolated-prov",
		caps: provider.Capabilities{DefaultIdleStop: "15m"},
		open: func(client.Host) (client.Lifecycle, error) { return m, nil },
	}
	a := newApp(engine.Deps{
		Store:     store,
		Providers: []provider.Provider{custom},
	}, localSessionHooks{})

	if a.engine.Store() != store {
		t.Fatal("app engine did not keep the injected Store")
	}
	if _, err := findProviderIn(a, "isolated-prov"); err != nil {
		t.Fatalf("findProviderIn(isolated-prov): %v", err)
	}
	ctx := withApp(context.Background(), a)
	h := client.Host{Name: "iso", Machine: &client.Machine{Provider: "isolated-prov", ID: "iso-1"}}
	if lc, err := client.OpenMachineContext(ctx, h); err != nil || lc != m {
		t.Fatalf("OpenMachineContext = (%v, %v), want (%v, nil)", lc, err, m)
	}
	// Idle-stop lookup and setup must resolve providers from the injected app,
	// not defaultApp().
	if !powersOffWhenIdle(ctx, "isolated-prov") {
		t.Fatal("powersOffWhenIdle(ctx, isolated-prov) = false, want true from injected app")
	}
	if powersOffWhenIdle(context.Background(), "isolated-prov") {
		t.Fatal("powersOffWhenIdle(background, isolated-prov) = true, want false on defaultApp")
	}
	var idleBuf bytes.Buffer
	if got := applyCreatedIdle(ctx, nil, &idleBuf, h, false); got == "" {
		t.Fatalf("applyCreatedIdle returned empty output (buf=%q), want idle setup from injected provider", idleBuf.String())
	}
	wantIdle := "20m"
	h.Machine.IdleStop = wantIdle
	if err := applyRemoteIdle(ctx, &idleBuf, h, parsedHostSettings{wantIdle: &wantIdle}); err != nil {
		t.Fatalf("applyRemoteIdle(injected provider): %v", err)
	}
	remotes := strings.Join(tr.Remotes(), "\n")
	if !strings.Contains(remotes, "idle setup 15m") || !strings.Contains(remotes, "idle setup 20m") {
		t.Fatalf("idle setup remotes = %q, want both default 15m and explicit 20m", remotes)
	}
	// Global registry remains untouched.
	if _, err := client.OpenMachine(h); err == nil {
		t.Fatal("isolated-prov leaked into legacy global registry")
	}
	if a.hooks.PrepareMirror == nil || a.hooks.PrepareResume == nil || a.hooks.StartSync == nil || a.hooks.PostAttach == nil {
		t.Fatalf("default local hooks were not wired by composition root: %+v", a.hooks)
	}
	engHooks := a.engine.LocalHooks()
	if engHooks.PrepareMirror == nil || engHooks.PrepareResume == nil || engHooks.StartSync == nil || engHooks.PostAttach == nil {
		t.Fatalf("engine LocalHooks were not wired by composition root: %+v", engHooks)
	}
}

func TestDescribeEngineErrorAndNeedsAnswer(t *testing.T) {
	root := Root()
	var buf bytes.Buffer

	ee := &engine.Error{
		Code:    "provider_not_found",
		Kind:    client.KindNotFound,
		Message: `no provider called "bogus"`,
		Try:     engine.Try{Text: "Use one of: lima, docker, e2b."},
	}
	code := finish(&buf, ee, root, false, false, true, nil)
	if code != 3 {
		t.Fatalf("engine.Error exit = %d, want 3; out=%s", code, buf.String())
	}
	if !strings.Contains(buf.String(), `"code":"provider_not_found"`) || !strings.Contains(buf.String(), `"kind":"not_found"`) {
		t.Fatalf("unexpected JSON output: %s", buf.String())
	}

	buf.Reset()
	na := engine.NewNeedsAnswer(engine.Question{
		Prompt: engine.MustPrompt(engine.PromptIDInstallHelper),
		Text:   "Install helper on box?",
		Need:   "a yes to install the helper on box",
	})
	code = finish(&buf, na, root, false, false, true, nil)
	if code != 4 {
		t.Fatalf("NeedsAnswer exit = %d, want 4; out=%s", code, buf.String())
	}
	var env struct {
		Error struct {
			Code string                 `json:"code"`
			Kind string                 `json:"kind"`
			Exit int                    `json:"exit"`
			Try  string                 `json:"try"`
			Data engine.NeedsAnswerData `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(buf.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal NeedsAnswer JSON: %v\n%s", err, buf.String())
	}
	if env.Error.Code != "needs_answer" || env.Error.Kind != "needs_answer" || env.Error.Exit != 4 {
		t.Fatalf("unexpected NeedsAnswer envelope: %+v", env.Error)
	}
	if !strings.Contains(env.Error.Try, brand.Name+" host add --yes") {
		t.Fatalf("Try = %q, want %s host add --yes", env.Error.Try, brand.Name)
	}
	if env.Error.Data.Field != "install_helper" || env.Error.Data.Flag != "--yes" {
		t.Fatalf("NeedsAnswer data = %+v", env.Error.Data)
	}
}

func TestPrompterObserverInputOff(t *testing.T) {
	var out bytes.Buffer
	p := &prompter{
		in:      strings.NewReader("y\n"),
		out:     &out,
		on:      false,
		line:    []string{"host", "add", "box"},
		flagsAt: 3,
		path:    brand.Name + " host add",
	}
	obs := p.observer()
	obs.Step(engine.Step{ID: "host.pin", State: engine.StepDone, Message: "pinned host key"})
	if !strings.Contains(out.String(), "✓ pinned host key") {
		t.Fatalf("observer step output = %q", out.String())
	}
	_, err := obs.Ask(context.Background(), engine.Question{
		Prompt: engine.MustPrompt(engine.PromptIDInstallHelper),
		Text:   "Install helper?",
		Need:   "a yes to install the helper",
	})
	var na *engine.NeedsAnswer
	if !errors.As(err, &na) || na.Field != "install_helper" || na.Flag != "--yes" {
		t.Fatalf("observer Ask = %v, want *engine.NeedsAnswer", err)
	}
	if !strings.HasSuffix(na.Try.FormatCLI(), " --yes") {
		t.Fatalf("observer Try = %q, want suffix --yes", na.Try.FormatCLI())
	}

	// AnswerString with Target includes the target value after the flag.
	pRm := &prompter{
		in:      strings.NewReader(""),
		out:     &out,
		on:      false,
		line:    []string{"host", "rm", "box", "--destroy"},
		flagsAt: 4,
		path:    brand.Name + " host rm",
	}
	_, err = pRm.observer().Ask(context.Background(), engine.Question{
		Prompt: engine.MustPrompt(engine.PromptIDHostRmDestroy),
		Need:   "the typed host name to delete box",
		Target: "box",
	})
	if !errors.As(err, &na) || !strings.HasSuffix(na.Try.FormatCLI(), " --confirm box") {
		t.Fatalf("observer AnswerString Try = %v, want suffix --confirm box", err)
	}

	// AnswerChoice includes the first choice after the flag.
	_, err = pRm.observer().Ask(context.Background(), engine.Question{
		Prompt:  engine.MustPrompt(engine.PromptIDHostRmRootStep),
		Need:    "how to undo recorded root steps on box",
		Choices: []string{"run", "print", "skip"},
	})
	if !errors.As(err, &na) || !strings.HasSuffix(na.Try.FormatCLI(), " --root-step run") {
		t.Fatalf("observer AnswerChoice Try = %v, want suffix --root-step run", err)
	}
}

func TestAttachAppIsolatesPersistentPreRunEAndExplicitHooks(t *testing.T) {
	// Write a broken config.toml in the process-default Store.
	defCfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", defCfg)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	brandCfgDir := filepath.Join(defCfg, brand.Name)
	if err := os.MkdirAll(brandCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brandCfgDir, "config.toml"), []byte("[ui]\nmotion = \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build an isolated app with a clean config directory and an explicit PostAttach hook.
	cleanCfg := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir: cleanCfg,
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	explicitCalled := false
	explicitHooks := localSessionHooks{
		PostAttach: func(context.Context, *cobra.Command, localAttachOutcome) error {
			explicitCalled = true
			return nil
		},
	}
	origActive := activeLocalHooks
	globalCalled := false
	activeLocalHooks = localSessionHooks{
		PostAttach: func(context.Context, *cobra.Command, localAttachOutcome) error {
			globalCalled = true
			return nil
		},
	}
	t.Cleanup(func() { activeLocalHooks = origActive })

	a := newApp(engine.Deps{Store: isoStore}, explicitHooks)
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"version"})
	if err := root.Execute(); err != nil {
		t.Fatalf("root.Execute(version): %v\nstderr=%q", err, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("isolated app leaked DefaultStore broken-config warning on stderr: %q", errOut.String())
	}

	// localHooksFor must keep the explicit app's hook rather than overriding it with activeLocalHooks.
	cmd := &cobra.Command{Use: "test"}
	cmd.SetContext(withApp(context.Background(), a))
	hooks := localHooksFor(cmd)
	if err := hooks.PostAttach(context.Background(), cmd, localAttachOutcome{}); err != nil {
		t.Fatal(err)
	}
	if !explicitCalled || globalCalled {
		t.Fatalf("localHooksFor called explicit=%v global=%v, want explicit=true global=false", explicitCalled, globalCalled)
	}
}
