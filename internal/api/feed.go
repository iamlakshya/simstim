package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// MaxFeedDecodedBytes caps the uncompressed size of a malicious-package feed
// document read by the host or egress process (spec 7.11).
const MaxFeedDecodedBytes = 64 << 20

// FeedDocument is the compact OSV malicious-package feed (MAL-* records)
// shipped with each release and updated via `host upgrade --feed` (spec 7.11).
type FeedDocument struct {
	Source      string       `json:"source,omitempty"`
	Licence     string       `json:"licence,omitempty"`
	GeneratedAt time.Time    `json:"generated_at,omitempty"`
	Records     []FeedRecord `json:"records"`
}

// FeedRecord describes one OSV MAL-* entry for a single ecosystem and package.
type FeedRecord struct {
	ID          string   `json:"id"`
	Ecosystem   string   `json:"ecosystem"`
	Package     string   `json:"package"`
	Versions    []string `json:"versions,omitempty"`
	AllVersions bool     `json:"all_versions,omitempty"`
}

// FeedInstallArgs is the request payload for the host bridge op `feed.install`
// (spec 7.11). Part names a file uploaded into artefacts/incoming/.
type FeedInstallArgs struct {
	Part   string `json:"part"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Count  int    `json:"count,omitempty"`
}

// FeedInstallResult is the response of `feed.install`.
type FeedInstallResult struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Count  int    `json:"count"`
	Path   string `json:"path"`
}

// ParseFeedBytes decodes either plain JSON or gzipped JSON into a FeedDocument.
func ParseFeedBytes(data []byte) (FeedDocument, error) {
	if len(data) == 0 {
		return FeedDocument{}, errors.New("malicious-package feed is empty")
	}
	var raw []byte
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return FeedDocument{}, fmt.Errorf("open gzipped feed: %w", err)
		}
		defer gr.Close()
		decoded, err := io.ReadAll(io.LimitReader(gr, MaxFeedDecodedBytes+1))
		if err != nil {
			return FeedDocument{}, fmt.Errorf("read gzipped feed: %w", err)
		}
		if len(decoded) > MaxFeedDecodedBytes {
			return FeedDocument{}, fmt.Errorf("decoded feed exceeds %d byte cap", MaxFeedDecodedBytes)
		}
		raw = decoded
	} else {
		if len(data) > MaxFeedDecodedBytes {
			return FeedDocument{}, fmt.Errorf("feed exceeds %d byte cap", MaxFeedDecodedBytes)
		}
		raw = data
	}
	var doc FeedDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return FeedDocument{}, fmt.Errorf("decode malicious-package feed: %w", err)
	}
	return doc, nil
}

// EncodeFeedGzip encodes doc as compact gzipped JSON.
func EncodeFeedGzip(doc FeedDocument) ([]byte, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode malicious-package feed: %w", err)
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return nil, fmt.Errorf("compress malicious-package feed: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("finish compressed feed: %w", err)
	}
	return buf.Bytes(), nil
}

// NormalizeFeedEcosystem canonicalises an OSV ecosystem string to one of
// "npm", "PyPI", "crates.io" or "Go".
func NormalizeFeedEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "npm":
		return "npm"
	case "pypi":
		return "PyPI"
	case "crates.io", "cargo":
		return "crates.io"
	case "go", "golang":
		return "Go"
	default:
		return strings.TrimSpace(eco)
	}
}

// NormalizeFeedPackage normalises a package name according to its ecosystem's
// canonical naming rules (PEP 503 for PyPI, hyphen/underscore equivalence for
// crates.io, lowercase for npm, exact case-sensitive module path for Go).
func NormalizeFeedPackage(ecosystem, name string) string {
	n := strings.TrimSpace(name)
	switch NormalizeFeedEcosystem(ecosystem) {
	case "npm":
		return strings.ToLower(n)
	case "PyPI":
		return NormalizePEP503(n)
	case "crates.io":
		return strings.ReplaceAll(strings.ToLower(n), "_", "-")
	case "Go":
		return n
	default:
		return strings.ToLower(n)
	}
}

// NormalizePEP503 implements Python PEP 503 project name normalisation:
// lowercase and collapse runs of '-', '_' or '.' to a single '-'.
func NormalizePEP503(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := range len(s) {
		c := s[i]
		if c == '-' || c == '_' || c == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteByte(c)
		prevDash = false
	}
	return b.String()
}
