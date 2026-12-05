package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/provider"
)

// Each C6 old form works, does what it did, warns once (plain and JSON where
// supported), is hidden from help, and stays quiet during shell completion
// (docs/contributing/cli-spec.md 3.3 and 10.5).
func TestC6OldFormsWorkAndWarnOnce(t *testing.T) {
	t.Run("root -v", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv("NO_COLOR", "1")
		wantOut, wantErr, wantCode := mainRun(t, "--version")
		if wantCode != 0 || wantErr != "" || !strings.HasPrefix(wantOut, brand.Name+" version ") {
			t.Fatalf("--version: exit %d, out %q, err %q", wantCode, wantOut, wantErr)
		}
		out, errOut, code := mainRun(t, "-v")
		if code != 0 || out != wantOut || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"-v" is now "--version"`) {
			t.Fatalf("-v: exit %d, out %q, err %q", code, out, errOut)
		}
		if help := ok(t, "--help"); strings.Contains(help, "-v,") || !strings.Contains(help, "--version") {
			t.Errorf("root help shows -v or hides --version:\n%s", help)
		}
	})

	t.Run("new -d and -C", func(t *testing.T) {
		th := newTestHost(t)
		t.Setenv("NO_COLOR", "1")
		dirA := filepath.Join(th.h.Home, "dir-a")
		dirB := filepath.Join(th.h.Home, "dir-b")
		_ = os.MkdirAll(dirA, 0o755)
		_ = os.MkdirAll(dirB, 0o755)

		// -C sets dir with no warning.
		out, errOut, code := mainRun(t, "new", "box", "-C", dirA, "--detach", "--wall", "none", "--downgrade", "--json", "--", "sleep", "60")
		var s client.Session
		if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &s) != nil || s.Cwd != dirA {
			t.Fatalf("new -C: exit %d, out %q, err %q", code, out, errOut)
		}

		// -d sets dir and warns once (plain).
		_, errOut, code = mainRun(t, "new", "box", "-d", dirB, "--detach", "--wall", "none", "--downgrade", "--", "sleep", "60")
		if code != 0 || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"new -d" is now "new -C"`) {
			t.Fatalf("new -d: exit %d, err %q", code, errOut)
		}
		list, _ := host.List()
		foundB := false
		for _, item := range list {
			if item.Cwd == dirB {
				foundB = true
			}
		}
		if !foundB {
			t.Errorf("new -d did not use %s: %+v", dirB, list)
		}

		// -d with --json warns as one JSON line on stderr.
		out, errOut, code = mainRun(t, "new", "box", "-d", dirA, "--detach", "--wall", "none", "--downgrade", "--json", "--", "sleep", "60")
		var warn struct {
			V       int
			Warning map[string]string
		}
		if code != 0 || json.Unmarshal([]byte(out), &s) != nil || s.Cwd != dirA ||
			json.Unmarshal([]byte(errOut), &warn) != nil || warn.Warning["old"] != "new -d" {
			t.Fatalf("new -d --json: exit %d, out %q, err %q", code, out, errOut)
		}

		// Last flag wins when -d and -C both appear, and -d still warns.
		out, errOut, code = mainRun(t, "new", "box", "-d", dirA, "-C", dirB, "--detach", "--wall", "none", "--downgrade", "--json", "--", "sleep", "60")
		if code != 0 || json.Unmarshal([]byte(out), &s) != nil || s.Cwd != dirB || !strings.Contains(errOut, `"new -d"`) {
			t.Fatalf("new -d -C: exit %d, out %q, err %q", code, out, errOut)
		}

		// Missing value on -d names -d, not the internal flag name.
		if got, code := lineErr(t, "new", "box", "-d"); code != 2 || !strings.Contains(got, "-d needs a value") {
			t.Errorf("new -d without value = exit %d:\n%s", code, got)
		}

		if help := ok(t, "new", "--help"); strings.Contains(help, "-d,") || !strings.Contains(help, "-C, --dir") {
			t.Errorf("new help:\n%s", help)
		}
	})

	t.Run("new --setup and --no-setup", func(t *testing.T) {
		th := newTestHost(t)
		t.Setenv("NO_COLOR", "1")
		repo := filepath.Join(th.h.Home, "repo")
		hook := filepath.Join(repo, "."+brand.Name, "setup")
		_ = os.MkdirAll(filepath.Dir(hook), 0o755)
		marker := filepath.Join(th.h.Home, "ran-old-setup")
		_ = os.WriteFile(hook, []byte("#!/bin/sh\necho RAN > "+marker+"\n"), 0o755)

		// --no-setup skips the script and warns once.
		_, errOut, code := mainRun(t, "new", "box", "-C", repo, "--detach", "--wall", "none", "--downgrade", "--no-setup", "--", "sleep", "60")
		if code != 0 || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"--no-setup" is now "--no-setup-script"`) {
			t.Fatalf("new --no-setup: exit %d, err %q", code, errOut)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Error("--no-setup ran the setup script")
		}

		// --setup runs the script and warns once.
		_, errOut, code = mainRun(t, "new", "box", "-C", repo, "--detach", "--wall", "none", "--downgrade", "--setup", "--", "sleep", "60")
		if code != 0 || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"--setup" is now "--setup-script"`) {
			t.Fatalf("new --setup: exit %d, err %q", code, errOut)
		}
		hosttest.WaitFor(t, 10*time.Second, "setup marker", func() bool {
			_, err := os.Stat(marker)
			return err == nil
		})

		// --setup-script and --no-setup-script conflict cleanly.
		if got, code := lineErr(t, "new", "box", "--detach", "--setup-script", "--no-setup-script"); code != 2 || !strings.Contains(got, "--setup-script and --no-setup-script cannot go together") {
			t.Errorf("conflict = exit %d:\n%s", code, got)
		}
		if help := ok(t, "new", "--help"); strings.Contains(help, "--setup ") || !strings.Contains(help, "--setup-script") || !strings.Contains(help, "--no-setup-script") {
			t.Errorf("new help:\n%s", help)
		}
	})

	t.Run("host alerts set --token-cmd and host alerts log -n", func(t *testing.T) {
		th := newTestHost(t)
		th.ch.Trusted = true
		if err := saveHost(t.Context(), th.ch); err != nil {
			t.Fatal(err)
		}
		t.Setenv("NO_COLOR", "1")
		out, errOut, code := mainRun(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/t", "--token-cmd", "echo tok")
		if code != 0 || !strings.Contains(out, "(token set)") || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"--token-cmd" is now "--token-command"`) {
			t.Fatalf("alerts set --token-cmd: exit %d, out %q, err %q", code, out, errOut)
		}
		if help := ok(t, "host", "alerts", "set", "--help"); strings.Contains(help, "--token-cmd") || !strings.Contains(help, "--token-command") {
			t.Errorf("alerts set help:\n%s", help)
		}

		_, errOut, code = mainRun(t, "host", "alerts", "log", "box", "-n", "3")
		if code != 0 || strings.Count(errOut, "Warning: ") != 1 || !strings.Contains(errOut, `"host alerts log -n" is now "host alerts log --lines"`) {
			t.Fatalf("alerts log -n: exit %d, err %q", code, errOut)
		}
		out, errOut, code = mainRun(t, "host", "alerts", "log", "box", "--json", "-n", "3")
		var warn struct {
			V       int
			Warning map[string]string
		}
		if code != 0 || !json.Valid([]byte(out)) || json.Unmarshal([]byte(errOut), &warn) != nil || warn.Warning["old"] != "host alerts log -n" {
			t.Fatalf("alerts log -n --json: exit %d, out %q, err %q", code, out, errOut)
		}
		if got, code := lineErr(t, "host", "alerts", "log", "box", "-n", "abc"); code != 2 || !strings.Contains(got, `-n "abc" is not a whole number`) {
			t.Errorf("alerts log -n abc = exit %d:\n%s", code, got)
		}
		if help := ok(t, "host", "alerts", "log", "--help"); strings.Contains(help, "-n,") || !strings.Contains(help, "--lines") {
			t.Errorf("alerts log help:\n%s", help)
		}
	})

	t.Run("host create and host add --local bare --memory and --disk", func(t *testing.T) {
		m, _ := withFake(t, nil)
		t.Setenv("NO_COLOR", "1")
		cp := &captureLocalProvider{m: m}
		origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
		t.Cleanup(func() {
			checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
		})
		checkLocalMac = func(context.Context) error { return nil }
		localMacSizing = func(context.Context) (int, int, error) { return 4, 6, nil }
		ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/limactl", nil }
		localMacProvider = func() provider.Provider { return cp }

		// Bare numbers warn once each and mean GiB.
		_, errOut, code := mainRun(t, "host", "add", "bare-mac", "--local", "--memory", "010", "--disk", "0x30", "--yes")
		if code != 0 || cp.got.Memory != 8<<30 || cp.got.Disk != 48<<30 ||
			strings.Count(errOut, `Warning: "--memory" without a unit`) != 1 ||
			strings.Count(errOut, `Warning: "--disk" without a unit`) != 1 {
			t.Fatalf("host add --local bare numbers: exit %d, req %+v, err %q", code, cp.got, errOut)
		}

		// Sizes with units do not warn.
		_, errOut, code = mainRun(t, "host", "add", "sized-mac", "--local", "--memory", "1.5G", "--disk", "50G", "--yes")
		if code != 0 || cp.got.Memory != 1536<<20 || cp.got.Disk != 50<<30 || strings.Contains(errOut, "Warning:") {
			t.Fatalf("host add --local sized: exit %d, req %+v, err %q", code, cp.got, errOut)
		}

		// host create uses the same parser: capture with fake provider.
		var gotReq provider.Request
		origProviders := providers
		providers = append(slices.Clone(providers), &funcProvider{name: "fakebox", m: m, onCreate: func(req provider.Request) { gotReq = req }})
		t.Cleanup(func() { providers = origProviders })

		_, errOut, code = mainRun(t, "host", "create", "fakebox", "fc1", "--memory", "8", "--disk", "40")
		if code != 0 || gotReq.Memory != 8<<30 || gotReq.Disk != 40<<30 ||
			strings.Count(errOut, `Warning: "--memory" without a unit`) != 1 ||
			strings.Count(errOut, `Warning: "--disk" without a unit`) != 1 {
			t.Fatalf("host create bare: exit %d, req %+v, err %q", code, gotReq, errOut)
		}
		_, errOut, code = mainRun(t, "host", "create", "fakebox", "fc2", "--memory", "8G", "--disk", "40G")
		if code != 0 || gotReq.Memory != 8<<30 || gotReq.Disk != 40<<30 || strings.Contains(errOut, "Warning:") {
			t.Fatalf("host create sized: exit %d, req %+v, err %q", code, gotReq, errOut)
		}
		if _, code := lineErr(t, "host", "create", "fakebox", "fc3", "--memory", "1.5"); code != 2 {
			t.Errorf("host create --memory 1.5 exited %d, want 2", code)
		}
	})

	t.Run("completion stays quiet for all old flags", func(t *testing.T) {
		hosttest.New(t)
		quiet := func(errOut string) bool {
			for _, l := range strings.Split(strings.TrimSpace(errOut), "\n") {
				if l != "" && !strings.HasPrefix(l, "Completion ended with directive:") {
					return false
				}
			}
			return true
		}
		for _, args := range [][]string{
			{cobra.ShellCompRequestCmd, "-v", ""},
			{cobra.ShellCompRequestCmd, "new", "box", "-d", ""},
			{cobra.ShellCompRequestCmd, "new", "box", "--setup", ""},
			{cobra.ShellCompRequestCmd, "new", "box", "--no-setup", ""},
			{cobra.ShellCompRequestCmd, "host", "alerts", "set", "box", "--token-cmd", ""},
			{cobra.ShellCompRequestCmd, "host", "alerts", "log", "box", "-n", ""},
			{cobra.ShellCompRequestCmd, "agents", "install", "claude", "--force", ""},
		} {
			_, errOut, err := runApart(t, args...)
			if err != nil || !quiet(errOut) {
				t.Errorf("completion %v: err %v, stderr %q", args, err, errOut)
			}
		}
	})
}

// funcProvider is a fake provider that captures provider.Request for host create tests.
type funcProvider struct {
	name     string
	m        client.Lifecycle
	onCreate func(provider.Request)
}

func (p *funcProvider) Name() string { return p.name }

func (p *funcProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	if p.onCreate != nil {
		p.onCreate(req)
	}
	return client.Host{
		Name:    req.Name,
		Machine: &client.Machine{Provider: "fake", ID: provider.MachineName(req.Name)},
	}, nil
}

func (p *funcProvider) Open(client.Host) (client.Lifecycle, error) { return p.m, nil }

// new rejects two words before "--", and allows "--" first to resolve the
// default or sole non-shared host (docs/contributing/cli-spec.md 10.4 and
// isolation-spec 14.10.1, 14.14).
func TestNewTwoWordsBeforeDash(t *testing.T) {
	newTestHost(t)
	t.Setenv(client.DefaultHostEnv(), "")
	got, code := lineErr(t, "new", "box", "htop")
	if code != 2 || !strings.Contains(got, "new takes one host. A command goes after --.") || !strings.Contains(got, "Try: "+brand.Name+" new box -- htop\n") {
		t.Errorf("new box htop = exit %d:\n%s", code, got)
	}
	// With 2 hosts and no default, "--" first fails with exit code 2.
	if err := client.SaveHost(context.Background(), client.Host{Name: "other", SSH: "dev@other"}); err != nil {
		t.Fatal(err)
	}
	got, code = lineErr(t, "new", "--", "htop")
	if code != 2 || !strings.Contains(got, "name a host: you have 2 hosts and no default") {
		t.Errorf("new -- htop (no default) = exit %d:\n%s", code, got)
	}
	// With a default host set, "--" first uses that host.
	if err := client.SaveDefaultHost(context.Background(), "box"); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := mainRun(t, "new", "--wall", "none", "--downgrade", "--detach", "--json", "--", "sleep", "60")
	var s client.Session
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &s) != nil || s.ID == "" {
		t.Errorf("new -- sleep 60 (with default) = exit %d, out=%q, err=%q", code, out, errOut)
	}
}

// After new -d ends, -d means --detach: `new box -d ~/src` fails with exit
// code 2 (two words before --), and `new -d ~/src` fails with exit code 3 (no
// host named "~/src") (docs/contributing/cli-spec.md 10.4 and 10.5).
func TestNewShortDAfterTheEnd(t *testing.T) {
	newTestHost(t)
	old := oldNewShortDir
	oldNewShortDir = nil
	t.Cleanup(func() { oldNewShortDir = old })

	// With a host: ~/src becomes a second word before "--" -> exit code 2.
	got, code := lineErr(t, "new", "box", "-d", "~/src")
	if code != 2 || !strings.Contains(got, "new takes one host. A command goes after --.") {
		t.Errorf("new box -d ~/src after end = exit %d:\n%s", code, got)
	}

	// Without a host: ~/src is read as the host name -> exit code 3.
	got, code = lineErr(t, "new", "-d", "~/src")
	if code != 3 || !strings.Contains(got, `no host named "~/src"`) {
		t.Errorf("new -d ~/src after end = exit %d:\n%s", code, got)
	}

	// -d actually detaches without warning.
	out, errOut, code := mainRun(t, "new", "box", "-d", "--wall", "none", "--downgrade", "--json", "--", "sleep", "60")
	var s client.Session
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &s) != nil || s.ID == "" {
		t.Fatalf("new box -d --json after end: exit %d, out %q, err %q", code, out, errOut)
	}
}
