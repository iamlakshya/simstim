package image

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSaveTarFilterScansSymlinkFilenameAndXattrs(t *testing.T) {
	const (
		secretVal = "sk-metadata-secret-9876543210"
		sentVal   = "snt-metadata-sentinel-1234567"
		decoyVal  = "dcy-metadata-decoy-abcdefghij"
	)

	buildTar := func(t *testing.T, hdr *tar.Header, body string) []byte {
		t.Helper()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if body != "" {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		return buf.Bytes()
	}

	cases := []struct {
		name       string
		hdr        *tar.Header
		wantSecret string
		secretVal  string
	}{
		{
			name: "symlink target holds secret",
			hdr: &tar.Header{
				Name:     "usr/local/share/link",
				Typeflag: tar.TypeSymlink,
				Linkname: "/opt/" + secretVal,
				Mode:     0o777,
			},
			wantSecret: "API_KEY",
			secretVal:  secretVal,
		},
		{
			name: "filename holds sentinel",
			hdr: &tar.Header{
				Name:     "usr/local/share/" + sentVal + ".txt",
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				Size:     0,
			},
			wantSecret: "SENTINEL_TOK",
			secretVal:  sentVal,
		},
		{
			name: "preserved user xattr holds decoy",
			hdr: &tar.Header{
				Name:     "usr/local/share/file.txt",
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				Size:     0,
				Format:   tar.FormatPAX,
				PAXRecords: map[string]string{
					"SCHILY.xattr.user.note": "prefix-" + decoyVal,
				},
			},
			wantSecret: "DECOY_TOK",
			secretVal:  decoyVal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTar(t, tc.hdr, "")
			var out bytes.Buffer
			_, _, _, err := filterAndScanSaveTar(bytes.NewReader(raw), &out, SaveStageConfig{
				Ref:       "meta-scan",
				Secrets:   map[string]string{"API_KEY": secretVal},
				Sentinels: map[string]string{"SENTINEL_TOK": sentVal},
				Decoys:    map[string]string{"DECOY_TOK": decoyVal},
			}, Limits{}.withDefaults())
			ie, ok := AsError(err)
			if !ok || ie.Code != CodeSecret {
				t.Fatalf("filterAndScanSaveTar err = %v, want %s", err, CodeSecret)
			}
			if !strings.Contains(ie.Message, tc.wantSecret) {
				t.Fatalf("error message %q did not name %s", ie.Message, tc.wantSecret)
			}
			if strings.Contains(ie.Message, tc.secretVal) {
				t.Fatalf("error message leaked secret value: %q", ie.Message)
			}
		})
	}
}

func TestSecretScannerRawAndThreeBase64Alignments(t *testing.T) {
	secretVal := "sk-ant-api03-supersecretvalue987654321"
	sentinelVal := "snt_opaque_gateway_sentinel_42"
	decoyVal := "decoy-token-do-not-save-9999"

	scanner := NewSecretScanner(
		map[string]string{"ANTHROPIC_API_KEY": secretVal},
		map[string]string{"gateway_sentinel": sentinelVal},
		map[string]string{"decoy_aws": decoyVal},
	)
	defer scanner.Clear()

	// Clean content passes.
	var dst bytes.Buffer
	if _, err := scanner.CopyAndScan("/etc/clean.txt", &dst, strings.NewReader("hello world nothing sensitive"), 29); err != nil {
		t.Fatalf("clean scan failed: %v", err)
	}

	// Build payloads for raw + all 3 base64 byte alignments (prefix len 0, 1, 2) + chunk boundary split.
	cases := []struct {
		name     string
		wantName string
		rawVal   string
		payload  []byte
	}{
		{
			name:     "raw_secret",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte("config: " + secretVal + "\n"),
		},
		{
			name:     "base64_align_0",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("AAA" + secretVal + "ZZZ"))),
		},
		{
			name:     "base64_align_1",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("A" + secretVal + "ZZZ"))),
		},
		{
			name:     "base64_align_2",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("AA" + secretVal + "ZZZ"))),
		},
		{
			name:     "chunk_boundary_split",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  append(append(bytes.Repeat([]byte("x"), 65530), []byte(secretVal)...), []byte("tail")...),
		},
		{
			name:     "sentinel_align_1",
			wantName: "gateway_sentinel",
			rawVal:   sentinelVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("!" + sentinelVal + "!"))),
		},
		{
			name:     "decoy_align_2",
			wantName: "decoy_aws",
			rawVal:   decoyVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("!!" + decoyVal + "!!"))),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := scanner.CopyAndScan("/etc/app/config.json", &out, bytes.NewReader(tc.payload), int64(len(tc.payload)))
			if err == nil {
				t.Fatalf("expected image_secret error for %s, got nil", tc.name)
			}
			ie, ok := AsError(err)
			if !ok || ie.Code != CodeSecret {
				t.Fatalf("expected image.Error{Code:%s}, got %T: %v", CodeSecret, err, err)
			}
			if !strings.Contains(ie.Message, "/etc/app/config.json") || !strings.Contains(ie.Message, tc.wantName) {
				t.Errorf("error message %q must name file path and secret name %q", ie.Message, tc.wantName)
			}
			if strings.Contains(ie.Message, tc.rawVal) || strings.Contains(ie.Hint, tc.rawVal) {
				t.Errorf("error leaked raw secret value in %q / %q", ie.Message, ie.Hint)
			}
		})
	}
}

func TestSecretScannerReusesBufferAcrossFiles(t *testing.T) {
	secret := "sk-reuse-secret-99887766"
	sc := NewSecretScanner(map[string]string{"API_KEY": secret})
	defer sc.Clear()

	clean := strings.Repeat("safe-content-line\n", 4096)
	var out1 bytes.Buffer
	if _, err := sc.CopyAndScan("/etc/a.txt", &out1, strings.NewReader(clean), int64(len(clean))); err != nil {
		t.Fatalf("first clean scan failed: %v", err)
	}
	if len(sc.scanBuf) == 0 {
		t.Fatalf("expected reusable scanBuf to be allocated")
	}
	firstPtr := &sc.scanBuf[0]
	for i, b := range sc.scanBuf {
		if b != 0 {
			t.Fatalf("scanBuf[%d] = %d after CopyAndScan returned; expected zeroed buffer", i, b)
		}
	}

	var out2 bytes.Buffer
	if _, err := sc.CopyAndScan("/etc/b.txt", &out2, strings.NewReader(clean), int64(len(clean))); err != nil {
		t.Fatalf("second clean scan failed: %v", err)
	}
	if &sc.scanBuf[0] != firstPtr {
		t.Fatalf("expected scanBuf to be reused across files without reallocating")
	}

	// Secret spanning the 64 KiB chunk boundary must still be caught on the reused buffer.
	boundary := strings.Repeat("A", scanChunkSize-5) + secret + "tail"
	var out3 bytes.Buffer
	_, err := sc.CopyAndScan("/etc/leaked.txt", &out3, strings.NewReader(boundary), int64(len(boundary)))
	ie, ok := AsError(err)
	if !ok || ie.Code != CodeSecret {
		t.Fatalf("expected image_secret across chunk boundary, got %v", err)
	}
	for i, b := range sc.scanBuf {
		if b != 0 {
			t.Fatalf("scanBuf[%d] = %d after secret match; expected zeroed buffer", i, b)
		}
	}
}
