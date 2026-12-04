package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

// Every short flag has one meaning everywhere, and belongs to the allowlist of
// docs/contributing/cli-spec.md 10.1. InitDefaultVersionFlag runs before the
// walk so that Cobra cannot silently re-add -v to the root.
func TestShortFlags(t *testing.T) {
	allowed := map[string]string{
		"a": "agent",
		"C": "dir",
		"d": "detach",
		"f": "force",
		"h": "help",
		"n": "name",
		"r": "recursive",
		"w": "worktree",
		"y": "yes",
	}
	checkTree := func(t *testing.T, root *cobra.Command) {
		t.Helper()
		root.InitDefaultVersionFlag()
		seen := map[string]string{}
		eachCommand(root, func(c *cobra.Command) {
			c.InitDefaultHelpFlag()
			visit := func(f *pflag.Flag) {
				if f.Shorthand == "" {
					return
				}
				if f.Hidden && isOldFlag(f) {
					return
				}
				want, ok := allowed[f.Shorthand]
				if !ok {
					t.Errorf("%s: short flag -%s (--%s) is not in the table of cli-spec 10.1", c.CommandPath(), f.Shorthand, f.Name)
					return
				}
				if f.Name != want {
					t.Errorf("%s: -%s names --%s, want --%s", c.CommandPath(), f.Shorthand, f.Name, want)
				}
				if prev, dup := seen[f.Shorthand]; dup && prev != f.Name {
					t.Errorf("%s: -%s means both --%s and --%s", c.CommandPath(), f.Shorthand, prev, f.Name)
				}
				seen[f.Shorthand] = f.Name
			}
			c.LocalFlags().VisitAll(visit)
			c.PersistentFlags().VisitAll(visit)
		})
	}
	t.Run("current tree", func(t *testing.T) {
		checkTree(t, Root())
	})
	t.Run("after new -d ends", func(t *testing.T) {
		old := oldNewShortDir
		oldNewShortDir = nil
		t.Cleanup(func() { oldNewShortDir = old })
		root := Root()
		checkTree(t, root)
		for _, name := range []string{"new", "resume"} {
			c, _, err := root.Find([]string{name})
			if err != nil {
				t.Fatal(err)
			}
			if f := c.Flags().Lookup("detach"); f == nil || f.Shorthand != "d" {
				t.Errorf("%s --detach shorthand after end = %+v, want -d", name, f)
			}
		}
	})
}

// Every flag in the shared-flags table of docs/contributing/cli-spec.md 10.2
// must be registered through its helper in internal/cli/flags.go.
func TestSharedFlagHelpers(t *testing.T) {
	shared := map[string]bool{
		"yes":           true,
		"force":         true,
		"confirm":       true,
		"json":          true,
		"dry-run":       true,
		"no-input":      true,
		"no-color":      true,
		"debug":         true,
		"debug-file":    true,
		"name":          true,
		"host":          true,
		"detach":        true,
		"memory-max":    true,
		"memory":        true,
		"cpus":          true,
		"secret":        true,
		"for":           true,
		"all":           true,
		"follow":        true,
		"since":         true,
		"fix":           true,
		"label":         true,
		"token-command": true,
		"root-step":     true,
		"images":        true,
		"profile":       true,
		"in":            true,
		"count":         true,
		"timeout":       true,
	}
	root := Root()
	eachCommand(root, func(c *cobra.Command) {
		check := func(f *pflag.Flag) {
			if f.Hidden && isOldFlag(f) {
				return
			}
			if shared[f.Name] && !isSharedFlag(f) {
				t.Errorf("%s: --%s must be defined with its helper in internal/cli/flags.go", c.CommandPath(), f.Name)
			}
			switch f.Name {
			case "yes":
				if f.Shorthand != "y" {
					t.Errorf("%s: --yes must have shorthand -y", c.CommandPath())
				}
			case "name":
				if f.Shorthand != "n" {
					t.Errorf("%s: --name must have shorthand -n", c.CommandPath())
				}
			case "force":
				want := ""
				if shortPath(c) == "cp" {
					want = "f"
				}
				if f.Shorthand != want {
					t.Errorf("%s: --force shorthand = %q, want %q", c.CommandPath(), f.Shorthand, want)
				}
			}
		}
		c.LocalFlags().VisitAll(check)
		c.PersistentFlags().VisitAll(check)
	})
}

func TestFlagParsers(t *testing.T) {
	t.Run("lists", func(t *testing.T) {
		got, err := parseNameList("--events", []string{"failed, oom", "started"}, false, "")
		if err != nil || !slices.Equal(got, []string{"failed", "oom", "started"}) {
			t.Fatalf("parseNameList = %v, %v", got, err)
		}
		for _, empty := range [][]string{{""}, {","}, {" , , "}, nil} {
			if _, err := parseNameList("--events", empty, false, "Name an event."); err == nil {
				t.Errorf("parseNameList(%q, allowEmpty=false) succeeded", empty)
			} else {
				var ue *client.UserError
				if !errors.As(err, &ue) || ue.Kind != client.KindUsage || ue.Hint != "Name an event." {
					t.Errorf("parseNameList(%q) error = %+v", empty, err)
				}
			}
			if got, err := parseNameList("--only", empty, true, ""); err != nil || len(got) != 0 {
				t.Errorf("parseNameList(%q, allowEmpty=true) = %v, %v", empty, got, err)
			}
		}
	})

	t.Run("sizes", func(t *testing.T) {
		for in, want := range map[string]int64{
			"1K":   1 << 10,
			"512M": 512 << 20,
			"1.5G": 1536 << 20,
			"4GiB": 4 << 30,
			"1T":   1 << 40,
		} {
			got, err := parseSizeFlag("--memory", in)
			if err != nil || got != want {
				t.Errorf("parseSizeFlag(%q) = %d, %v, want %d", in, got, err, want)
			}
		}
		for _, bad := range []string{"", "4", "1.5", "0G", "0.0001K", "-1G", "4X", "10000000T"} {
			_, err := parseSizeFlag("--memory", bad)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Kind != client.KindUsage {
				t.Errorf("parseSizeFlag(%q) = %v, want KindUsage", bad, err)
			}
		}
	})

	t.Run("legacy GiB sizes", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		for in, want := range map[string]int64{
			"8":    8 << 30,
			"010":  8 << 30,
			"0x10": 16 << 30,
			"0":    0,
			"-4":   0,
		} {
			root := Root()
			cmd, _, _ := root.Find([]string{"host", "create"})
			var got int64
			var err error
			_, errOut := captureOutput(t, func() {
				got, err = parseLegacyGiBSizeFlag(cmd, "--memory", in, oldCreateMemoryBare)
			})
			if err != nil || got != want {
				t.Errorf("parseLegacyGiBSizeFlag(%q) = %d, %v, want %d", in, got, err, want)
			}
			if strings.Count(errOut, "Warning: ") != 1 {
				t.Errorf("parseLegacyGiBSizeFlag(%q) warnings = %q, want 1", in, errOut)
			}
		}
		// Sized values do not warn.
		root := Root()
		cmd, _, _ := root.Find([]string{"host", "create"})
		var got int64
		var err error
		_, errOut := captureOutput(t, func() {
			got, err = parseLegacyGiBSizeFlag(cmd, "--memory", "1.5G", oldCreateMemoryBare)
		})
		if err != nil || got != 1536<<20 || errOut != "" {
			t.Errorf("parseLegacyGiBSizeFlag(1.5G) = %d, %v, stderr %q", got, err, errOut)
		}
		// Bare floats, bad units, and overflows fail with exit code 2.
		for _, bad := range []string{"1.5", "lots", "999999999999999999999", "4294967296"} {
			root = Root()
			cmd, _, _ = root.Find([]string{"host", "create"})
			_, err := parseLegacyGiBSizeFlag(cmd, "--memory", bad, oldCreateMemoryBare)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Kind != client.KindUsage {
				t.Errorf("parseLegacyGiBSizeFlag(%q) = %v, want KindUsage", bad, err)
			}
		}
		// After the old form ends (old == nil), bare integers fail with exit code 2.
		_, err = parseLegacyGiBSizeFlag(cmd, "--memory", "8", nil)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Kind != client.KindUsage {
			t.Errorf("parseLegacyGiBSizeFlag(8, nil) = %v, want KindUsage", err)
		}
	})

	t.Run("durations", func(t *testing.T) {
		if d, never, err := parseDurationFlag("--idle-stop", "", true, time.Minute); err != nil || d != 0 || never {
			t.Errorf("empty = %v, %v, %v", d, never, err)
		}
		if d, never, err := parseDurationFlag("--idle-stop", "never", true, time.Minute); err != nil || d != 0 || !never {
			t.Errorf("never = %v, %v, %v", d, never, err)
		}
		if _, _, err := parseDurationFlag("--delay", "never", false, 0); err == nil {
			t.Error("never allowed when allowNever=false")
		}
		if d, never, err := parseDurationFlag("--idle-stop", "30m", true, time.Minute); err != nil || d != 30*time.Minute || never {
			t.Errorf("30m = %v, %v, %v", d, never, err)
		}
		for _, bad := range []string{"30s", "soon"} {
			_, _, err := parseDurationFlag("--idle-stop", bad, true, time.Minute)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Kind != client.KindUsage {
				t.Errorf("parseDurationFlag(%q) = %v, want KindUsage", bad, err)
			}
		}
	})
}

func TestListFlagsAcceptRepeatedAndCommas(t *testing.T) {
	t.Run("alerts set --events", func(t *testing.T) {
		newTestHost(t)
		for _, bad := range [][]string{
			{"host", "alerts", "set", "box", "--events", ""},
			{"host", "alerts", "set", "box", "--events", ","},
			{"host", "alerts", "set", "box", "--events", " , , "},
		} {
			if got, code := lineErr(t, bad...); code != 2 || !strings.Contains(got, "--events needs at least one value") {
				t.Errorf("%v = exit %d: %s", bad, code, got)
			}
		}
		out := ok(t, "host", "alerts", "set", "box", "--command", "true", "--events", "failed", "--events", "oom,started")
		if !strings.Contains(out, "events   failed, oom, started") {
			t.Errorf("repeated --events:\n%s", out)
		}
	})

	t.Run("debug start --only", func(t *testing.T) {
		newTestHost(t)
		newSession(t, "dbglist", "/bin/sh", "-c", "exec sleep 60")
		out := okSaid(t, "debug", "start", "box/dbglist", "--only", "attach", "--only", "memory")
		if !strings.Contains(out, "(attach, memory)") {
			t.Errorf("repeated --only:\n%s", out)
		}
	})

	t.Run("host add --label", func(t *testing.T) {
		labels, err := parseLabels([]string{"provider=gcp,region=eu", "tier=dev"})
		if err != nil || labels["provider"] != "gcp" || labels["region"] != "eu" || labels["tier"] != "dev" {
			t.Errorf("parseLabels = (%+v, %v)", labels, err)
		}
		for _, bad := range []string{"foo", "=bar", "bad key=1", "a\tb=1"} {
			if _, err := parseLabels([]string{bad}); err == nil {
				t.Errorf("parseLabels(%q) succeeded, want error", bad)
			}
		}
		if got, code := lineErr(t, "host", "add", "box", "--label", "bad key=1"); code != 2 {
			t.Errorf("host add --label bad key: exit %d, want 2\n%s", code, got)
		}
	})

	t.Run("new --secret commas and repeated", func(t *testing.T) {
		th := newTestHost(t)
		th.ch.Trusted = true
		if err := saveHost(t.Context(), th.ch); err != nil {
			t.Fatal(err)
		}
		writeSettings(t, "[secrets]\nONE = \"echo v1\"\nTWO = \"echo v2\"\nTHREE = \"echo v3\"\n")
		outFile := filepath.Join(th.h.Home, "secrets.out")
		okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "ONE,TWO", "--secret", "THREE", "--", "/bin/sh", "-c", "printf '%s,%s,%s' \"$ONE\" \"$TWO\" \"$THREE\" > "+outFile+"; exec sleep 60")
		hosttest.WaitFor(t, 10*time.Second, "secrets file", func() bool {
			b, err := os.ReadFile(outFile)
			return err == nil && string(b) == "v1,v2,v3"
		})
		if _, code := lineErr(t, "new", "box", "--detach", "--secret", ""); code != 2 {
			t.Errorf("empty --secret exited %d, want 2", code)
		}
	})

	t.Run("new --expose commas and repeated", func(t *testing.T) {
		root := Root()
		cmd, _, err := root.Find([]string{"new"})
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.ParseFlags([]string{"--expose", "ONE,TWO", "--expose", "THREE"}); err != nil {
			t.Fatal(err)
		}
		got, err := cmd.Flags().GetStringSlice("expose")
		if err != nil || !slices.Equal(got, []string{"ONE", "TWO", "THREE"}) {
			t.Errorf("--expose = %v, %v", got, err)
		}
		if _, code := lineErr(t, "new", "box", "--detach", "--expose", ""); code != 2 {
			t.Errorf("empty --expose exited %d, want 2", code)
		}
	})

	t.Run("setup --agents repeated and -n", func(t *testing.T) {
		root := Root()
		cmd, rest, err := root.Find([]string{"setup", "--host", "box", "-n", "mybox", "--agents", "claude", "--agents", "codex", "--yes"})
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.ParseFlags(rest); err != nil {
			t.Fatal(err)
		}
		if got, _ := cmd.Flags().GetString("name"); got != "mybox" {
			t.Errorf("setup -n = %q, want mybox", got)
		}
		if got, _ := cmd.Flags().GetStringSlice("agents"); !slices.Equal(got, []string{"claude", "codex"}) {
			t.Errorf("setup --agents = %v, want [claude codex]", got)
		}
	})
}
