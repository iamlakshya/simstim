package egress

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func makePktLine(payload string) []byte {
	return fmt.Appendf(nil, "%04x%s", len(payload)+4, payload)
}

func makeReceivePackBody(lines []string, trailingPack []byte) []byte {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(makePktLine(l))
	}
	buf.WriteString("0000")
	buf.Write(trailingPack)
	return buf.Bytes()
}

func TestExtractGitReceivePackRepo(t *testing.T) {
	tests := []struct {
		path string
		want string
		ok   bool
	}{
		{"/acme/app.git/git-receive-pack", "acme/app", true},
		{"/acme/app/git-receive-pack", "acme/app", true},
		{"/org/sub/team/app.git/git-receive-pack", "org/sub/team/app", true},
		{"/acme/app.git/git-upload-pack", "", false},
		{"/onlyone/git-receive-pack", "", false},
		{"/git-receive-pack", "", false},
		{"/acme/../evil/git-receive-pack", "", false},
		{"/acme//app/git-receive-pack", "", false},
	}
	for _, tc := range tests {
		got, ok := ExtractGitReceivePackRepo(tc.path)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ExtractGitReceivePackRepo(%q) = (%q, %v), want (%q, %v)", tc.path, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseReceivePackCommandsValid(t *testing.T) {
	zero40 := strings.Repeat("0", 40)
	sha1A := "1111111111111111111111111111111111111111"
	sha1B := "2222222222222222222222222222222222222222"
	sha256A := strings.Repeat("a", 64)
	sha256B := strings.Repeat("b", 64)

	body := makeReceivePackBody([]string{
		fmt.Sprintf("%s %s refs/heads/%s/abc23456/fix\x00report-status side-band-64k agent=git/2.47\n", zero40, sha1A, brand.Name),
		fmt.Sprintf("%s %s refs/heads/%s/abc23456/second\n", sha1A, sha1B, brand.Name),
	}, []byte("PACK\x00\x00\x00\x02dummy-pack-bytes"))

	cmds, err := ParseReceivePackCommands(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("ParseReceivePackCommands valid SHA-1: %v", err)
	}
	if len(cmds) != 2 {
		t.Fatalf("len(cmds) = %d, want 2", len(cmds))
	}
	if cmds[0].OldOID != zero40 || cmds[0].NewOID != sha1A || cmds[0].Ref != "refs/heads/"+brand.Name+"/abc23456/fix" {
		t.Fatalf("unexpected cmd[0]: %+v", cmds[0])
	}
	if cmds[1].OldOID != sha1A || cmds[1].NewOID != sha1B || cmds[1].Ref != "refs/heads/"+brand.Name+"/abc23456/second" {
		t.Fatalf("unexpected cmd[1]: %+v", cmds[1])
	}

	// SHA-256 repository object IDs also parse cleanly.
	body256 := makeReceivePackBody([]string{
		fmt.Sprintf("%s %s refs/heads/%s/abc23456/sha256\x00report-status\n", sha256A, sha256B, brand.Name),
	}, []byte("PACK"))
	cmds256, err := ParseReceivePackCommands(bytes.NewReader(body256))
	if err != nil {
		t.Fatalf("ParseReceivePackCommands valid SHA-256: %v", err)
	}
	if len(cmds256) != 1 || cmds256[0].NewOID != sha256B {
		t.Fatalf("unexpected SHA-256 cmds: %+v", cmds256)
	}
}

func TestParseReceivePackCommandsRejectsMalformed(t *testing.T) {
	sha1 := strings.Repeat("a", 40)
	sha256 := strings.Repeat("b", 64)
	validRef := "refs/heads/" + brand.Name + "/abc23456/fix"

	cases := []struct {
		name string
		body []byte
	}{
		{"empty", nil},
		{"flush_only", []byte("0000")},
		{"delim_pkt", []byte("0001")},
		{"response_end_pkt", []byte("0002")},
		{"invalid_len_0003", []byte("0003")},
		{"empty_pkt_0004", []byte("0004")},
		{"uppercase_hex_len", []byte("000Aabcdef")},
		{"non_hex_len", []byte("zzzz")},
		{"truncated_before_flush", makePktLine(sha1 + " " + sha1 + " " + validRef + "\n")},
		{"truncated_payload", []byte("0020short")},
		{"nul_on_second_line", makeReceivePackBody([]string{
			sha1 + " " + sha1 + " " + validRef + "\x00report-status\n",
			sha1 + " " + sha1 + " " + validRef + "\x00second-cap\n",
		}, nil)},
		{"push_cert_directive", makeReceivePackBody([]string{
			"push-cert\x00report-status\n",
		}, nil)},
		{"extra_space_field", makeReceivePackBody([]string{
			sha1 + " " + sha1 + " " + validRef + " extra\n",
		}, nil)},
		{"bad_oid_length", makeReceivePackBody([]string{
			"1234 " + sha1 + " " + validRef + "\n",
		}, nil)},
		{"mixed_sha1_sha256", makeReceivePackBody([]string{
			sha1 + " " + sha256 + " " + validRef + "\n",
		}, nil)},
		{"uppercase_oid", makeReceivePackBody([]string{
			strings.Repeat("A", 40) + " " + sha1 + " " + validRef + "\n",
		}, nil)},
		{"empty_ref", makeReceivePackBody([]string{
			sha1 + " " + sha1 + " \n",
		}, nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if cmds, err := ParseReceivePackCommands(bytes.NewReader(tc.body)); err == nil {
				t.Fatalf("ParseReceivePackCommands(%s) succeeded with %+v, want error", tc.name, cmds)
			}
		})
	}
}

func TestValidateReceivePackCommands(t *testing.T) {
	prefix := "refs/heads/" + brand.Name + "/abc23456/"
	zero := strings.Repeat("0", 40)
	shaA := strings.Repeat("1", 40)
	shaB := strings.Repeat("2", 40)

	if err := ValidateReceivePackCommands([]ReceivePackCommand{
		{OldOID: zero, NewOID: shaA, Ref: prefix + "fix"},
		{OldOID: shaA, NewOID: shaB, Ref: prefix + "nested/branch"},
	}, prefix); err != nil {
		t.Fatalf("valid session branches rejected: %v", err)
	}

	refused := []struct {
		name   string
		cmds   []ReceivePackCommand
		prefix string
	}{
		{"empty_cmds", nil, prefix},
		{"empty_prefix", []ReceivePackCommand{{OldOID: zero, NewOID: shaA, Ref: prefix + "fix"}}, ""},
		{"main_branch", []ReceivePackCommand{{OldOID: shaA, NewOID: shaB, Ref: "refs/heads/main"}}, prefix},
		{"other_session_branch", []ReceivePackCommand{{OldOID: shaA, NewOID: shaB, Ref: "refs/heads/" + brand.Name + "/other999/fix"}}, prefix},
		{"delete_session_branch", []ReceivePackCommand{{OldOID: shaA, NewOID: zero, Ref: prefix + "fix"}}, prefix},
		{"tag_push", []ReceivePackCommand{{OldOID: zero, NewOID: shaA, Ref: "refs/tags/v1.0.0"}}, prefix},
		{"dotdot_escape", []ReceivePackCommand{{OldOID: zero, NewOID: shaA, Ref: prefix + "../main"}}, prefix},
		{"empty_suffix", []ReceivePackCommand{{OldOID: zero, NewOID: shaA, Ref: prefix}}, prefix},
		{"lock_suffix", []ReceivePackCommand{{OldOID: zero, NewOID: shaA, Ref: prefix + "foo.lock"}}, prefix},
		{"second_cmd_bad", []ReceivePackCommand{
			{OldOID: zero, NewOID: shaA, Ref: prefix + "fix"},
			{OldOID: shaA, NewOID: shaB, Ref: "refs/heads/main"},
		}, prefix},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateReceivePackCommands(tc.cmds, tc.prefix); err == nil {
				t.Fatalf("ValidateReceivePackCommands(%s) allowed, want error", tc.name)
			}
		})
	}
}

func FuzzParseReceivePackCommands(f *testing.F) {
	prefix := "refs/heads/" + brand.Name + "/fuzz2345/"
	shaA := strings.Repeat("1", 40)
	shaB := strings.Repeat("2", 40)
	zero := strings.Repeat("0", 40)

	f.Add(makeReceivePackBody([]string{
		zero + " " + shaA + " " + prefix + "fix\x00report-status\n",
	}, []byte("PACK")))
	f.Add(makeReceivePackBody([]string{
		shaA + " " + shaB + " refs/heads/main\n",
	}, nil))
	f.Add(makeReceivePackBody([]string{
		shaA + " " + zero + " " + prefix + "fix\n",
	}, nil))
	f.Add([]byte("0000"))
	f.Add([]byte("0001"))
	f.Add([]byte("ffff"))
	f.Add([]byte("not-a-pkt-line"))

	f.Fuzz(func(t *testing.T, data []byte) {
		cmds, err := ParseReceivePackCommands(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(cmds) == 0 || len(cmds) > maxReceivePackCommands {
			t.Fatalf("unexpected command count: %d", len(cmds))
		}
		for _, c := range cmds {
			if len(c.OldOID) != len(c.NewOID) || (len(c.OldOID) != 40 && len(c.OldOID) != 64) {
				t.Fatalf("accepted invalid OID lengths: %q %q", c.OldOID, c.NewOID)
			}
			if c.Ref == "" || strings.ContainsAny(c.Ref, "\x00\r\n\t ") {
				t.Fatalf("accepted invalid ref: %q", c.Ref)
			}
		}
		if verr := ValidateReceivePackCommands(cmds, prefix); verr == nil {
			for _, c := range cmds {
				if isZeroOID(c.NewOID) {
					t.Fatalf("validator allowed ref delete: %+v", c)
				}
				if !strings.HasPrefix(c.Ref, prefix) {
					t.Fatalf("validator allowed ref outside prefix %q: %q", prefix, c.Ref)
				}
			}
		}
	})
}
