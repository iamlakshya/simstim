package cli

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/tui"
)

func TestLauncherCommandsForwardIOStreamsAndNoColor(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	defer outW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer errR.Close()
	defer errW.Close()

	origLauncher, origDemo := runTUILauncher, runTUIDemo
	t.Cleanup(func() {
		runTUILauncher = origLauncher
		runTUIDemo = origDemo
	})

	var gotLauncherOpts, gotDemoOpts tui.Options
	var gotDemoEmpty bool
	runTUILauncher = func(_ context.Context, o tui.Options) error {
		gotLauncherOpts = o
		return nil
	}
	runTUIDemo = func(_ context.Context, empty bool, o tui.Options) error {
		gotDemoEmpty = empty
		gotDemoOpts = o
		return nil
	}

	tty := true
	ios := &IOStreams{
		In:     inR,
		Out:    outW,
		ErrOut: errW,
		InTTY:  &tty,
		OutTTY: &tty,
		ErrTTY: &tty,
	}

	if code := MainWithIO([]string{"--no-color"}, ios); code != 0 {
		t.Fatalf("root --no-color: exit %d", code)
	}
	if gotLauncherOpts.In != inR || gotLauncherOpts.Out != outW || gotLauncherOpts.ErrOut != errW || !gotLauncherOpts.NoColor {
		t.Fatalf("home forwarded options = (%v, %v, %v, NoColor=%v), want injected files and NoColor=true",
			gotLauncherOpts.In, gotLauncherOpts.Out, gotLauncherOpts.ErrOut, gotLauncherOpts.NoColor)
	}

	if code := MainWithIO([]string{"demo", "--empty", "--no-color"}, ios); code != 0 {
		t.Fatalf("demo --empty --no-color: exit %d", code)
	}
	if !gotDemoEmpty || gotDemoOpts.In != inR || gotDemoOpts.Out != outW || gotDemoOpts.ErrOut != errW || !gotDemoOpts.NoColor {
		t.Fatalf("demo forwarded options = (empty=%v, %v, %v, %v, NoColor=%v), want (true, injected files, NoColor=true)",
			gotDemoEmpty, gotDemoOpts.In, gotDemoOpts.Out, gotDemoOpts.ErrOut, gotDemoOpts.NoColor)
	}

	gotLauncherOpts = tui.Options{}
	if code := MainWithIO([]string{"flip", "--no-color"}, ios); code != 0 {
		t.Fatalf("flip --no-color: exit %d", code)
	}
	if !gotLauncherOpts.Switcher || gotLauncherOpts.In != inR || gotLauncherOpts.Out != outW || gotLauncherOpts.ErrOut != errW || !gotLauncherOpts.NoColor {
		t.Fatalf("flip forwarded options = (Switcher=%v, %v, %v, %v, NoColor=%v), want (true, injected files, NoColor=true)",
			gotLauncherOpts.Switcher, gotLauncherOpts.In, gotLauncherOpts.Out, gotLauncherOpts.ErrOut, gotLauncherOpts.NoColor)
	}
}

func TestHostDoctorFixesJSONUsesTwoMinuteBudget(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"doctor.fix"}
	tr.Answers = map[string]any{api.OpDoctorFix: []api.Fix{}}
	if err := client.SaveHosts(context.Background(), []client.Host{
		{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}},
	}); err != nil {
		t.Fatal(err)
	}
	origRoute, origFixes := hostRouteFunc, runHostFixesJSON
	t.Cleanup(func() {
		hostRouteFunc = origRoute
		runHostFixesJSON = origFixes
	})
	hostRouteFunc = func(context.Context, client.Host) string { return "direct" }

	var gotCtx context.Context
	runHostFixesJSON = func(ctx context.Context, conn *client.Conn, h client.Host, d client.HostInfo) error {
		gotCtx = ctx
		return hostFixesJSON(ctx, conn, h, d)
	}

	parentCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: bytes.NewReader(nil), Out: &out, ErrOut: &errOut}
	a := defaultApp()
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"host", "doctor", "box", "--fix", "-y", "--json"})
	if _, err := root.ExecuteContextC(withIO(withApp(parentCtx, a), ios)); err != nil {
		t.Fatalf("host doctor --fix -y --json: %v (err=%q)", err, errOut.String())
	}
	if gotCtx == nil {
		t.Fatal("hostFixesJSON was not called")
	}
	dl, ok := gotCtx.Deadline()
	if !ok {
		t.Fatal("expected parent 3m deadline on hostFixesJSON ctx")
	}
	if rem := time.Until(dl); rem < 2*time.Minute {
		t.Fatalf("hostFixesJSON ctx deadline remaining = %v, want > 2m (not clamped to 60s collectHostDoctor timeout)", rem)
	}
}
