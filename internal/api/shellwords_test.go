package api

import (
	"slices"
	"testing"
)

func TestSplitShellWords(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want []string
	}{
		{`/opt/my\ editor/bin --arg "hello world" 'a b'`, []string{"/opt/my editor/bin", "--arg", "hello world", "a b"}},
		{`"" --flag`, []string{"", "--flag"}},
		{"cmd\t'x\\y'\n\"a\\\"b\"", []string{"cmd", `x\y`, `a"b`}},
		// Non-ASCII whitespace (NBSP U+00A0) is preserved as part of the word, matching shell whitespace rules.
		{"/bin/judge\u00a0arg", []string{"/bin/judge\u00a0arg"}},
	}
	for _, tc := range cases {
		got, err := SplitShellWords(tc.in)
		if err != nil {
			t.Fatalf("SplitShellWords(%q): %v", tc.in, err)
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("SplitShellWords(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{`cmd "unterminated`, `cmd 'unterminated`, `cmd trailing\`} {
		if _, err := SplitShellWords(bad); err == nil {
			t.Errorf("SplitShellWords(%q) unexpectedly succeeded", bad)
		}
	}
}
