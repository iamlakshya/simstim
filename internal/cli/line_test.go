package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestWithNameRunIgnoresAgentFlags(t *testing.T) {
	root := Root()
	runCmd, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatalf("Find(run): %v", err)
	}
	cases := []struct {
		name string
		line []string
		err  *client.UnknownNameError
		with string
		want []string
	}{
		{
			name: "agent --host with same typo stays untouched",
			line: []string{"run", "--host", "boxe", "claude", "--host", "boxe"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"run", "--host", "box", "claude", "--host", "boxe"},
		},
		{
			name: "agent --host with different value does not hide prefix typo",
			line: []string{"run", "--host", "boxe", "claude", "--host", "other"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"run", "--host", "box", "claude", "--host", "other"},
		},
		{
			name: "inline --host= before agent ignores agent --host=",
			line: []string{"run", "--host=boxe", "claude", "--host=other"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"run", "--host=box", "claude", "--host=other"},
		},
		{
			name: "root flag before run and agent --host after",
			line: []string{"--no-color", "run", "--host", "boxe", "claude", "--host", "other"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"--no-color", "run", "--host", "box", "claude", "--host", "other"},
		},
		{
			name: "root persistent value flag whose value equals subcommand name",
			line: []string{"--debug-file", "run", "run", "--host", "boxe", "claude", "--host", "other"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"--debug-file", "run", "run", "--host", "box", "claude", "--host", "other"},
		},
		{
			name: "explicit -- delimiter before agent",
			line: []string{"run", "--host", "boxe", "--", "claude", "--host", "other"},
			err:  &client.UnknownNameError{Name: "boxe", Flag: "host"},
			with: "box",
			want: []string{"run", "--host", "box", "--", "claude", "--host", "other"},
		},
		{
			name: "positional agent typo keeps agent flags intact",
			line: []string{"run", "claud", "--host", "other"},
			err:  &client.UnknownNameError{Name: "claud", Arg: 0},
			with: "claude",
			want: []string{"run", "claude", "--host", "other"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := withName(runCmd, tc.line, tc.err, tc.with)
			if !ok {
				t.Fatalf("withName(%v) = (_, false), want (%v, true)", tc.line, tc.want)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("withName(%v) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}

func TestFlagOnAndParsesRespectRunBoundary(t *testing.T) {
	root := Root()
	runCmd, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatalf("Find(run): %v", err)
	}

	// Agent flags past unknown run flags or agent name must not alter CLI flags.
	if flagOn(runCmd, []string{"run", "--unknown", "claude", "--json"}, "json") {
		t.Fatal("flagOn treated agent --json after unknown run flag as CLI --json")
	}
	if !flagOn(runCmd, []string{"run", "--no-color", "--host", "nope", "claude", "--no-color=false"}, "no-color") {
		t.Fatal("flagOn let agent --no-color=false override CLI --no-color")
	}
	if flagOn(runCmd, []string{"--debug-file", "--json", "run", "claude"}, "json") {
		t.Fatal("flagOn treated --debug-file value --json as CLI --json")
	}
	if !flagOn(nil, []string{"--json"}, "json") {
		t.Fatal("flagOn(nil, [--json], json) = false, want true")
	}

	// End-to-end: `run --unknown claude --json` must emit plain text error, not JSON.
	var out, errOut bytes.Buffer
	code := MainWithIO([]string{"run", "--unknown", "claude", "--json"}, &IOStreams{
		In: strings.NewReader(""), Out: &out, ErrOut: &errOut,
	})
	if code != 2 || strings.HasPrefix(strings.TrimSpace(errOut.String()), "{") {
		t.Fatalf("run --unknown claude --json: code=%d stderr=%q, want exit 2 plain text", code, errOut.String())
	}

	// parses validates DisableFlagParsing run prefix and required agent name.
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"run"}, false},
		{[]string{"run", "--bogus"}, false},
		{[]string{"run", "--host"}, false},
		{[]string{"run", "--new=bogus", "claude"}, false},
		{[]string{"run", "--help"}, true},
		{[]string{"run", "claude"}, true},
		{[]string{"run", "--host", "box", "claude", "--bogus"}, true},
		{[]string{"--no-color", "run", "claude"}, true},
	} {
		if got := parses(tc.args); got != tc.want {
			t.Errorf("parses(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}

	// End-to-end typo suggestion on unrunnable `runn --bogus` falls back to `run --help`.
	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"runn", "--bogus"}, &IOStreams{
		In: strings.NewReader(""), Out: &out, ErrOut: &errOut,
	})
	if code != 2 || !strings.Contains(errOut.String(), "Try: "+brand.Name+" run --help") {
		t.Fatalf("runn --bogus: code=%d stderr=%q, want Try: %s run --help", code, errOut.String(), brand.Name)
	}
}
