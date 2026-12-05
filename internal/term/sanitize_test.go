package term

import "testing"

func TestSanitizerDropsQueries(t *testing.T) {
	in := "\x1b]99;i=opentui-notifications:p=?;\x1b\\a\x1b[c\x1b[>c\x1b[6n\x1b[>q\x1b[?u\x1b]11;?\x07\x1b]52;c;?\x1b\\\x1bP+q544e\x1b\\\x1b[?2004$p\x1b[14tb" +
		"\x1b[>4n\x1b[22;0t\x1b[31mc\x1b]0;keep\x07"
	var s Sanitizer
	got := string(s.Feed([]byte(in)))
	want := "ab\x1b[>4n\x1b[22;0t\x1b[31mc\x1b]0;keep\x07"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestSanitizerKeepsNonQueryOSCWithQuestionMark(t *testing.T) {
	keep := []string{
		"\x1b]0;Ready?\x07",
		"\x1b]1;Icon?\x1b\\",
		"\x1b]2;Ready?\x07",
		"\x1b]2;a;?;b\x07",
		"\x1b]7;file://host/dir?x=1\x07",
		"\x1b]8;;https://example.test/page?\x1b\\",
		"\x1b]9;Needs input?\x07",
		"\x1b]777;notify;Agent;Approve?\x07",
		"\x1b]99;i=1:d=0;Ready?\x1b\\",
		"\x1b]22;pointer\x07",
		"\x1b]52;c;SGVsbG8=\x07",
	}
	for _, seq := range keep {
		var s Sanitizer
		got := string(s.Feed([]byte(seq))) + string(s.Flush())
		if got != seq {
			t.Errorf("non-query OSC %q was changed to %q", seq, got)
		}
	}

	drop := []string{
		"\x1b]4;1;?\x07",
		"\x1b]4;0;rgb:00/00/00;1;?\x1b\\",
		"\x1b]5;0;?\x07",
		"\x1b]10;?\x07",
		"\x1b]10;rgb:ff/ff/ff;?\x07",
		"\x1b]11;?\x1b\\",
		"\x1b]21;foreground=?\x1b\\",
		"\x1b]22;?\x07",
		"\x1b]22;?pointer\x07",
		"\x1b]50;?\x07",
		"\x1b]52;c;?\x1b\\",
		"\x1b]99;i=1:p=?;\x1b\\",
	}
	for _, seq := range drop {
		var s Sanitizer
		got := string(s.Feed([]byte(seq))) + string(s.Flush())
		if got != "" {
			t.Errorf("query OSC %q was kept as %q", seq, got)
		}
	}
}
