package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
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

type streamingPackReader struct {
	prefix    []byte
	prefixOff int
	rem       int64
	readTotal *atomic.Int64
}

func (r *streamingPackReader) Read(p []byte) (int, error) {
	if r.prefixOff < len(r.prefix) {
		n := copy(p, r.prefix[r.prefixOff:])
		r.prefixOff += n
		if r.readTotal != nil {
			r.readTotal.Add(int64(n))
		}
		return n, nil
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	want := min(int64(len(p)), r.rem)
	for i := range want {
		p[i] = 'P'
	}
	r.rem -= want
	if r.readTotal != nil {
		r.readTotal.Add(want)
	}
	return int(want), nil
}

func (r *streamingPackReader) Close() error { return nil }

func TestGitReceivePackStreamsLargePackfileWithout64MiBBuffering(t *testing.T) {
	const packSize = MaxDecodedBodyBytes + (4 << 20) // 68 MiB > 64 MiB cap
	const (
		zeroOID = "0000000000000000000000000000000000000000"
		newOID  = "1111111111111111111111111111111111111111"
	)

	t.Run("streams_plain_packfile_over_64MiB", func(t *testing.T) {
		var upstreamReceived atomic.Int64
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				t.Errorf("upstream io.Copy: %v", err)
			}
			upstreamReceived.Store(n)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("push-ok"))
		}))
		defer upstream.Close()

		eng, err := NewEngine(Config{
			Session:   "box/sess1",
			SessionID: "sess1",
			Sandbox:   SandboxConfig{Preset: PresetBalanced},
			Network: NetworkConfig{
				Allow:        []string{"github.com:80"},
				Push:         []string{"github.com/alice/app"},
				UploadBudget: "1MiB",
			},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		dialer := NewSafeDialer(nil, eng)
		dialer.Resolver = staticTestResolver{netip.MustParseAddr("93.184.216.34")}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		}
		srv, err := NewServer(ServerOptions{Engine: eng, Dialer: dialer})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		header := makeReceivePackBody([]string{
			fmt.Sprintf("%s %s %sfeat\x00report-status\n", zeroOID, newOID, eng.SessionRefPrefix()),
		}, nil)
		body := &streamingPackReader{prefix: header, rem: packSize}
		req := httptest.NewRequest(http.MethodPost, "http://github.com/alice/app.git/git-receive-pack", body)
		req.ContentLength = int64(len(header)) + packSize
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "push-ok" {
			t.Fatalf("large git push = %d %q, want 200 push-ok", rec.Code, rec.Body.String())
		}
		wantBytes := int64(len(header)) + packSize
		if got := upstreamReceived.Load(); got != wantBytes {
			t.Fatalf("upstream received %d bytes, want %d", got, wantBytes)
		}
	})

	t.Run("peeks_gzip_header_and_replays_full_stream", func(t *testing.T) {
		rawHeader := makeReceivePackBody([]string{
			fmt.Sprintf("%s %s refs/heads/%s/sess1/feat\x00report-status\n", zeroOID, newOID, brand.Name),
		}, nil)
		trailing := bytes.Repeat([]byte("PACKDATA"), 16<<10)
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		if _, err := gw.Write(rawHeader); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Write(trailing); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		hdr := http.Header{"Content-Encoding": {"gzip"}}
		peeked, replay, err := peekReceivePackHeader(io.NopCloser(bytes.NewReader(gzBuf.Bytes())), hdr)
		if err != nil {
			t.Fatalf("peekReceivePackHeader(gzip): %v", err)
		}
		defer func() { _ = replay.Close() }()
		if !bytes.Equal(peeked, rawHeader) {
			t.Fatalf("peeked header mismatch: got %d bytes, want %d", len(peeked), len(rawHeader))
		}
		replayedWire, err := io.ReadAll(replay)
		if err != nil {
			t.Fatalf("ReadAll replay: %v", err)
		}
		if !bytes.Equal(replayedWire, gzBuf.Bytes()) {
			t.Fatal("replayed gzip wire bytes do not match original stream")
		}
	})

	t.Run("refused_branch_does_not_buffer_trailing_packfile", func(t *testing.T) {
		var readBytes atomic.Int64
		header := makeReceivePackBody([]string{
			fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", zeroOID, newOID),
		}, nil)
		body := &streamingPackReader{prefix: header, rem: packSize, readTotal: &readBytes}
		peeked, replay, err := peekReceivePackHeader(body, http.Header{})
		if err != nil {
			t.Fatalf("peekReceivePackHeader: %v", err)
		}
		defer func() { _ = replay.Close() }()
		cmds, err := ParseReceivePackCommands(bytes.NewReader(peeked))
		if err != nil {
			t.Fatalf("ParseReceivePackCommands: %v", err)
		}
		if verr := ValidateReceivePackCommands(cmds, "refs/heads/"+brand.Name+"/sess1/"); verr == nil {
			t.Fatal("expected refs/heads/main to be refused")
		}
		if got := readBytes.Load(); got != int64(len(header)) {
			t.Fatalf("read %d bytes from packfile stream, want only header %d bytes", got, len(header))
		}
	})
}
