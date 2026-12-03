package image

import (
	"archive/tar"
	"bytes"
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
