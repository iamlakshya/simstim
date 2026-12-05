package bundle_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/bundle"
	"github.com/iamlakshya/simstim/internal/redact"
)

// The home folders of the tests, built at run time, so that no tracked
// file spells a real user's home folder (scripts/check-private.sh).
var (
	usersAlice = "/Users" + "/alice"
	homeAlice  = "/home" + "/alice"
)

func testScrubber() *bundle.Scrubber {
	return bundle.NewScrubber(bundle.Values{
		Hosts:    []string{"my-vps", "alice@build.example.net:2222", "dev", "203.0.113.50"},
		Laptop:   []string{"alices-mbp.local", "alices-mbp"},
		Users:    []string{"alice", "ubuntu"},
		Homes:    []string{usersAlice, homeAlice},
		Sessions: []string{"svc", "fix login bug", "net", "api"},
		Folders:  []string{"~/src/acme", homeAlice + "/src/acme/web", "/tmp", "~"},
		Keys:     []string{"~/.ssh/id_work"},
	})
}

// jsonString is s as JSON writes it in a string, with its escapes.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// The rules match whole tokens and whole paths only, and leave generic
// names, the records' own words and loopback alone.
func TestTheRulesMatchWholeTokensAndPaths(t *testing.T) {
	fp := "SHA256:" + strings.Repeat("Ab1+", 10) + "xyz"
	cases := []struct{ in, want string }{
		{"session=svc host=my-vps", "session=<session-1> host=<host-1>"},
		{"github.com/x/internal/svc.Secret", "github.com/x/internal/svc.Secret"},
		{"attach my-vps/svc.", "attach <host-1>/<session-1>."},
		{"api schema session", "api schema session"},
		{"ssh://my-vps:22/x", "ssh://<host-1>:22/x"},
		{`{"user":"alice","cat":"net"}`, `{"user":"<user>","cat":"net"}`},
		{"user=ubuntu on dev as root", "user=ubuntu on dev as root"},
		{usersAlice + "/src/acme/main.go:12", "~/<folder-1>/main.go:12"},
		{"cwd=" + homeAlice + "/src/acme/web.", "cwd=~/<folder-2>."},
		{homeAlice + "2/x " + "/home" + "/bob/y", "~/x ~/y"},
		{"/home/ubuntu/x /home/linuxbrew/.linuxbrew/bin /tmp/x", "/home/ubuntu/x /home/linuxbrew/.linuxbrew/bin /tmp/x"},
		{"connect to 203.0.113.7 port 22, again 203.0.113.7.", "connect to <addr-1> port 22, again <addr-1>."},
		{"[2001:db8::7]:22", "[<addr-2>]:22"},
		{"127.0.0.1 ::1 0.0.0.0 at 12:34:56 v1.2.3", "127.0.0.1 ::1 0.0.0.0 at 12:34:56 v1.2.3"},
		{"mail alice@example.com now", "mail <email> now"},
		{"key " + fp + " ok", "key <fingerprint> ok"},
		{"name: fix login bug.", "name: <session-2>."},
		{"box.example-tailnet.ts.net up", "<host-3> up"},
		{"Offering public key: " + usersAlice + "/.ssh/id_work ED25519", "Offering public key: <key-1> ED25519"},
		{"from alices-mbp.local and ALICES-MBP", "from <laptop> and <laptop>"},
		{"build.example.net", "<host-2>"},
		{`text":"err=\"dial my-vps: refused\"\nmy-vps"`, `text":"err=\"dial <host-1>: refused\"\n<host-1>"`},
		{"<host-1> stays", "<host-1> stays"},
		// The gaps that the review found.
		{jsonString("dial <my-vps>: refused"), jsonString("dial <") + "<host-1>" + jsonString(">: refused")},
		{jsonString("a=1&host=my-vps&u=alice"), "a=1" + jsonString("&") + "host=<host-1>" + jsonString("&") + "u=<user>"},
		{"connect my-vps.internal ok", "connect <host-1>.internal ok"},
		{"host|my-vps|up a+my-vps #my-vps", "host|<host-1>|up a+<host-1> #<host-1>"},
		{"host my-vps", "host <host-1>"},
		{"user alice/my-vps", "user <user>/<host-1>"},
		{"file=%2FUsers%2Falice%2Fx u=alice%40box", "file=~%2Fx u=<user>%40box"},
		{"/users/alice/x " + "/home" + "/josé/y", "~/x ~/y"},
		{"from 198.051.100.023", "from <addr-3>"},
		{"ControlGroup=/user.slice/user-1000.slice/user" + "@1000.service/app.slice", "ControlGroup=/user.slice/user-1000.slice/user" + "@1000.service/app.slice"},
	}
	s := testScrubber()
	for _, c := range cases {
		got := string(s.Scrub([]byte(c.in)))
		if got != c.want {
			t.Errorf("Scrub(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
		if k := s.Check([]byte(got)); k != "" {
			t.Errorf("Check(%q) still finds %s", got, k)
		}
		if again := string(s.Scrub([]byte(got))); again != got {
			t.Errorf("a second Scrub changed %q to %q", got, again)
		}
	}
}

// The last check searches for each known value on its own, in any case,
// so a value that the rules miss keeps its file out. A value inside a
// longer word, or after a slash, does not.
func TestTheLastCheckFindsWhatTheRulesMiss(t *testing.T) {
	s := testScrubber()
	for in, want := range map[string]string{
		"ssh_my-vps":                      bundle.KindHost,
		"MY-VPS_2":                        bundle.KindHost,
		"émy-vps":                         bundle.KindHost,
		"x" + homeAlice + "y/z":           "",
		"x " + strings.ToUpper(homeAlice): bundle.KindHome,
		"internal/svc and fix-svc":        "",
		"svcs and svc2":                   "",
		"from 203.0.113.9":                bundle.KindAddr,
		"<host-1> <user> (hidden)":        "",
	} {
		if got := s.Check([]byte(in)); got != want {
			t.Errorf("Check(%q) = %q, want %q", in, got, want)
		}
	}
}

// A profile keeps its function names, and loses the home folder from the
// file name of each mapping and function. It stays a profile that the
// reader can read again.
func TestAProfileLosesItsHomeFolder(t *testing.T) {
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&buf, 0); err != nil {
		t.Fatal(err)
	}
	_, self, _, _ := runtime.Caller(0)
	home := filepath.Dir(filepath.Dir(self)) // internal/, as if it were a home folder
	s := bundle.NewScrubber(bundle.Values{Homes: []string{home}})
	out, table, err := bundle.RewriteProfile(buf.Bytes(), s.RewritePath)
	if err != nil {
		t.Fatal(err)
	}
	files, funcs := 0, 0
	for _, str := range table {
		if strings.Contains(str.S, home) {
			t.Errorf("a string still holds the home folder: %s", str.S)
		}
		if str.File && strings.HasPrefix(str.S, "~/bundle/") {
			files++
		}
		if strings.Contains(str.S, "TestAProfileLosesItsHomeFolder") {
			funcs++
		}
	}
	if files == 0 || funcs == 0 {
		t.Fatalf("files from ~ %d, this function's name %d", files, funcs)
	}
	z, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := io.ReadAll(z); err != nil || bytes.Contains(plain, []byte(home)) {
		t.Fatalf("the rewritten profile: %v", err)
	}
	if _, again, err := bundle.RewriteProfile(out, s.RewritePath); err != nil || len(again) != len(table) {
		t.Fatalf("the rewritten profile does not read again: %v, %d strings, want %d", err, len(again), len(table))
	}
	if _, _, err := bundle.RewriteProfile([]byte("not a profile"), s.RewritePath); err == nil {
		t.Error("a file that is not a profile was read")
	}
}

// A saved window holds a home folder when its program was built without
// -trimpath; a generic one does not count.
func TestASavedWindowWithAHomeFolder(t *testing.T) {
	s := testScrubber()
	if !s.HoldsHome([]byte("\x00\x05"+usersAlice+"/go/pkg\x00")) || !s.HoldsHome([]byte("x/home"+"/carol/src")) {
		t.Error("a home folder went unseen")
	}
	if s.HoldsHome([]byte("\x00/home/runner/work/x\x00runtime/proc.go")) {
		t.Error("a generic home folder counted")
	}
}

func TestScrubberUsesSharedTokenShapeRedaction(t *testing.T) {
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	ant := "sk-ant-" + "api03-" + strings.Repeat("Ab12_cd34-", 8) + "Ab12_cd34X"
	secretVal := `Tok+1/2=A&b<"C"`
	in := []byte("token " + ghp + "\nkey " + ant + "\nraw " + secretVal + "\n")

	wantTokens, wantCount := redact.TokenShapes([]byte("token " + ghp + "\nkey " + ant + "\n"))
	if wantCount != 2 {
		t.Fatalf("redact.TokenShapes count = %d, want 2", wantCount)
	}

	s := bundle.NewScrubber(bundle.Values{Secrets: []string{secretVal}})
	got := s.Scrub(in)
	if !strings.HasPrefix(string(got), string(wantTokens)) {
		t.Fatalf("bundle Scrubber diverged from redact.TokenShapes:\ngot:  %q\nwant prefix: %q", got, wantTokens)
	}
	if strings.Contains(string(got), secretVal) || !strings.Contains(string(got), redact.Placeholder) {
		t.Fatalf("bundle Scrubber missed literal secret: %q", got)
	}
	if k := s.Check(got); k != "" {
		t.Fatalf("bundle Check failed after Scrub: %q on %q", k, got)
	}
	if k := s.Check([]byte("unredacted " + ghp)); k != bundle.KindSecret {
		t.Fatalf("bundle Check on raw token = %q, want %q", k, bundle.KindSecret)
	}
	if k := s.Check([]byte("unredacted " + secretVal)); k != bundle.KindSecret {
		t.Fatalf("bundle Check on raw secret = %q, want %q", k, bundle.KindSecret)
	}
}

func TestNewScrubberPreservesOrderingAndNumberingAtScale(t *testing.T) {
	hosts := make([]string, 0, 502)
	hosts = append(hosts, "alpha", "alpha-long")
	for i := range 500 {
		hosts = append(hosts, "hostbox-"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+string(rune('0'+i%10)))
	}
	sessions := make([]string, 0, 504)
	sessions = append(sessions, "api", "first work", "first work", "second work", "first work extra")
	for i := range 500 {
		sessions = append(sessions, "sess-"+string(rune('a'+i%26))+"-"+string(rune('a'+(i/26)%26))+"-"+string(rune('0'+i%10)))
	}

	s := bundle.NewScrubber(bundle.Values{Hosts: hosts, Sessions: sessions})
	got := string(s.Scrub([]byte("host=alpha-long-1 other=alpha s1=\"first work\" s2=\"first work extra\" s3=\"second work\" ts=box.example-tailnet.ts.net ts2=box.example-tailnet.ts.net-extra")))
	if strings.Contains(got, "alpha") {
		t.Fatalf("host names leaked: %s", got)
	}
	if !strings.Contains(got, `s1="<session-1>"`) || !strings.Contains(got, `s2="<session-3>"`) || !strings.Contains(got, `s3="<session-2>"`) {
		t.Fatalf("unexpected session numbering or phrase priority: %s", got)
	}
	if strings.Contains(got, "box.example-tailnet.ts.net") {
		t.Fatalf("dynamic tailnet host leaked: %s", got)
	}
}
