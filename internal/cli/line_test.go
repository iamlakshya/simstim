package cli

import (
	"slices"
	"testing"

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
