package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestMisplacedRunFlagHint(t *testing.T) {
	hosttest.New(t)
	cases := []struct {
		name    string
		args    []string
		wantTry string
	}{
		{
			name:    "claude moved before flag without duplication",
			args:    []string{"run", "-p", "hi", "claude"},
			wantTry: brand.Name + " run claude -p hi",
		},
		{
			name:    "codex preserved instead of hardcoding claude",
			args:    []string{"run", "-p", "hi", "codex"},
			wantTry: brand.Name + " run codex -p hi",
		},
		{
			name:    "valid leading run flags preserved before reordered agent",
			args:    []string{"run", "--host", "my-vps", "-p", "hi", "codex"},
			wantTry: brand.Name + " run --host my-vps codex -p hi",
		},
		{
			name:    "no agent falls back to run help",
			args:    []string{"run", "-p", "hi"},
			wantTry: brand.Name + " run --help",
		},
		{
			name:    "multiple distinct agents falls back to run help",
			args:    []string{"run", "-p", "claude", "codex"},
			wantTry: brand.Name + " run --help",
		},
		{
			name:    "duplicate agent token falls back to run help",
			args:    []string{"run", "-p", "claude", "claude"},
			wantTry: brand.Name + " run --help",
		},
		{
			name:    "agent after double dash falls back to run help",
			args:    []string{"run", "-p", "hi", "--", "codex"},
			wantTry: brand.Name + " run --help",
		},
		{
			name:    "invalid leading host name falls back to run help",
			args:    []string{"run", "--host", "bad; host", "-p", "hi", "codex"},
			wantTry: brand.Name + " run --help",
		},
		{
			name:    "oversized argument falls back to run help",
			args:    []string{"run", "-p", strings.Repeat("a", 4500), "codex"},
			wantTry: brand.Name + " run --help",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, code := lineErr(t, tc.args...)
			if code != 2 {
				t.Fatalf("code = %d, want 2\n%s", code, got)
			}
			wantLine := "Try: " + tc.wantTry
			var found bool
			for _, line := range strings.Split(got, "\n") {
				if line == wantLine {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("got:\n%s\nwant exact line: %q", got, wantLine)
			}
		})
	}
}

func TestRunFlagCompletionNoDuplicates(t *testing.T) {
	completionFixture(t)
	localFlags := []string{
		"--continue", "--host", "--new", "--no-setup-script",
		"--pull", "--setup-script", "--sync", "--wall",
	}
	for _, req := range [][]string{
		{cobra.ShellCompRequestCmd, "run", "--"},
		{cobra.ShellCompRequestCmd, "run", "--new", "--"},
	} {
		out, errOut, err := runApart(t, req...)
		if err != nil || !isQuietCompStderr(errOut) {
			t.Fatalf("%v: err=%v stderr=%q", req, err, errOut)
		}
		counts := map[string]int{}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if line == "" || strings.HasPrefix(line, ":") {
				continue
			}
			flag, _, _ := strings.Cut(line, "\t")
			counts[flag]++
		}
		for _, fl := range localFlags {
			if counts[fl] != 1 {
				t.Errorf("%v: flag %s count = %d, want 1\noutput:\n%s", req, fl, counts[fl], out)
			}
		}
		for fl, n := range counts {
			if n > 1 {
				t.Errorf("%v: duplicate completion %s (%d times)\noutput:\n%s", req, fl, n, out)
			}
		}
	}
}

func TestDoctorFormatHostValidation(t *testing.T) {
	for _, bad := range []string{"--bad", "box; id", "bad name"} {
		err := validateDoctorFormat("", false, false, bad)
		if err == nil {
			t.Fatalf("validateDoctorFormat(%q) = nil, want error", bad)
		}
		rep := describe(err, nil)
		if strings.Contains(rep.try, bad) {
			t.Fatalf("validateDoctorFormat(%q) repeated invalid host in Try: %q", bad, rep.try)
		}
		if !strings.Contains(rep.try, "<host>") || !strings.HasSuffix(rep.try, ".") {
			t.Fatalf("validateDoctorFormat(%q) Try = %q, want <host> placeholder and trailing full stop", bad, rep.try)
		}
	}

	err := validateDoctorFormat("", false, false, "my-vps")
	if err == nil {
		t.Fatal("validateDoctorFormat(my-vps) = nil, want error")
	}
	rep := describe(err, nil)
	if !strings.Contains(rep.try, "my-vps") || !strings.HasSuffix(rep.try, ".") {
		t.Fatalf("validateDoctorFormat(my-vps) Try = %q, want my-vps and trailing full stop", rep.try)
	}
}

func TestTryHintCapitalisationAndFullStop(t *testing.T) {
	warn := configFinding{Severity: "warning", Code: "warn_only", Message: "note"}
	cases := []struct {
		name     string
		findings []configFinding
		errFiles []string
		wantSub  string
	}{
		{
			name:     "host_unknown with warning keeps targeted hint",
			findings: []configFinding{warn, {Severity: "error", Code: "host_unknown"}},
			errFiles: []string{"config.toml"},
			wantSub:  "Run " + brand.Name + " host ls",
		},
		{
			name:     "host_rule_layer with warning keeps targeted hint",
			findings: []configFinding{warn, {Severity: "error", Code: "host_rule_layer"}},
			errFiles: []string{"config.toml"},
			wantSub:  "Run " + brand.Name + " host default <host>",
		},
		{
			name:     "unknown_key with warning keeps line and suggestion",
			findings: []configFinding{warn, {Severity: "error", Code: "unknown_key", Line: 4, Suggestions: []string{"motion"}}},
			errFiles: []string{"config.toml"},
			wantSub:  `Fix line 4 of config.toml (try "motion")`,
		},
		{
			name:     "multiple errors in one file",
			findings: []configFinding{{Severity: "error", Code: "bad_value"}, {Severity: "error", Code: "bad_value"}},
			errFiles: []string{"config.toml"},
			wantSub:  "Fix the errors in config.toml",
		},
		{
			name:     "multiple files",
			findings: []configFinding{{Severity: "error", Code: "bad_value"}, {Severity: "error", Code: "bad_value"}},
			errFiles: []string{"config.toml", "hosts.toml"},
			wantSub:  "Fix the errors above",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := configCheckTryHint(tc.findings, tc.errFiles)
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("configCheckTryHint = %q, want substring %q", got, tc.wantSub)
			}
			if got[0] < 'A' || got[0] > 'Z' {
				t.Fatalf("configCheckTryHint = %q, want capitalised sentence", got)
			}
			if !strings.HasSuffix(got, ".") {
				t.Fatalf("configCheckTryHint = %q, want trailing full stop", got)
			}
		})
	}

	// Non-terminal run error hint ends with a full stop.
	hosttest.New(t)
	if err := client.SaveHosts(t.Context(), []client.Host{{Name: "box", SSH: "dev@box"}}); err != nil {
		t.Fatal(err)
	}
	got, code := lineErr(t, "run", "--host", "box", "claude")
	if code != 2 || !strings.Contains(got, "--agent claude --detach.") {
		t.Fatalf("non-terminal run error: code=%d\n%s", code, got)
	}

	// rememberFolderSessionOrWarn capitalises its Try: sentence.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badStore := client.NewStore(client.Roots{ConfigDir: t.TempDir(), StateDir: blocker, CacheDir: t.TempDir(), HomeDir: t.TempDir()})
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	cmd := &cobra.Command{Use: "run"}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(t.Context(), newApp(engine.Deps{Store: badStore}, localSessionHooks{})))
	rememberFolderSessionOrWarn(cmd, client.FolderSession{Folder: "/tmp/proj", Agent: "claude", Host: "box", SessionID: "abcd2345"})
	if !strings.Contains(errOut.String(), "Try: Attach directly with "+brand.Name+" attach box/abcd2345.") {
		t.Fatalf("rememberFolderSessionOrWarn stderr = %q", errOut.String())
	}
}

func TestPrintErrorDoesNotTruncateLongTryCommand(t *testing.T) {
	root := Root()
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}

	longQuoted := brand.Name + " new box --dir '/tmp/" + strings.Repeat("a", maxShownRunes+50) + "'"
	var buf bytes.Buffer
	printError(&buf, &client.UserError{
		Msg:  "folder missing",
		Hint: longQuoted,
		Code: "missing_dir",
		Kind: client.KindUsage,
	}, run, false, false)
	out := buf.String()
	wantTry := "Try: " + brand.Name + " run --help\n"
	if !strings.HasSuffix(out, wantTry) {
		t.Fatalf("oversized usage Try was truncated instead of atomic fallback:\n%s", out)
	}
	if strings.Contains(out, "'/tmp/aaa") {
		t.Fatalf("oversized Try leaked partial quoted command:\n%s", out)
	}

	// KindFailed falls back atomically to debugHint.
	buf.Reset()
	printError(&buf, &client.UserError{
		Msg:  "host failed",
		Hint: longQuoted,
		Code: "host_failed",
		Kind: client.KindFailed,
	}, run, false, false)
	if !strings.HasSuffix(buf.String(), "Try: "+debugHint+"\n") {
		t.Fatalf("oversized KindFailed Try:\n%s", buf.String())
	}

	// Short command wrapped in >4000 raw control bytes still cleans and prints intact.
	buf.Reset()
	ctrlHint := strings.Repeat("\x00\x1b", 2500) + brand.Name + " host ls"
	printError(&buf, &client.UserError{
		Msg:  "bad host",
		Hint: ctrlHint,
		Code: "bad_host",
		Kind: client.KindUsage,
	}, run, false, false)
	if !strings.HasSuffix(buf.String(), "Try: "+brand.Name+" host ls\n") {
		t.Fatalf("cleaned short Try did not print intact:\n%s", buf.String())
	}
}

func TestPolicyDoorItemsMatchCanonicalAPI(t *testing.T) {
	doors := api.PolicyLogDoors()
	if len(policyDoorItems) != len(doors) {
		t.Fatalf("len(policyDoorItems) = %d, want %d (%v)", len(policyDoorItems), len(doors), doors)
	}
	canonical := make(map[string]bool, len(doors))
	for i, d := range doors {
		canonical[d] = true
		if policyDoorItems[i].val != d {
			t.Fatalf("policyDoorItems[%d].val = %q, want %q", i, policyDoorItems[i].val, d)
		}
		if strings.TrimSpace(policyDoorItems[i].desc) == "" {
			t.Fatalf("policyDoorItems[%d] (%q) has empty description", i, d)
		}
	}
	for k := range policyDoorDescs {
		if !canonical[k] {
			t.Fatalf("policyDoorDescs has stale key %q not in api.PolicyLogDoors()", k)
		}
	}
}

func TestCompleteHostsWithAutoAndFormatHostCompletions(t *testing.T) {
	hosts := []client.Host{
		{Name: "zeta", SSH: "dev@zeta"},
		{Name: "alpha", SSH: "dev@alpha"},
	}
	got := formatHostCompletions(hosts, "")
	if len(got) != 2 || !strings.HasPrefix(got[0], "alpha\t") || !strings.HasPrefix(got[1], "zeta\t") {
		t.Fatalf("formatHostCompletions = %q, want sorted alpha then zeta", got)
	}
	if hosts[0].Name != "zeta" {
		t.Fatalf("formatHostCompletions mutated input slice: %+v", hosts)
	}

	isoStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	if err := isoStore.SaveHosts(t.Context(), hosts); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{Use: "run"}
	cmd.SetContext(withApp(t.Context(), newApp(engine.Deps{Store: isoStore}, localSessionHooks{})))
	items, dir := completeHostsWithAuto(cmd, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("directive = %v, want NoFileComp", dir)
	}
	if len(items) != 3 || !strings.HasPrefix(items[0], "auto\t") || !strings.HasPrefix(items[1], "alpha\t") || !strings.HasPrefix(items[2], "zeta\t") {
		t.Fatalf("completeHostsWithAuto = %q, want auto, alpha, zeta", items)
	}
}
