// Package feed encodes, decodes and normalises OSV malicious-package feed
// documents shared by the client, host helper and egress gateway (spec 7.11).
package feed

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// MaxDecodedBytes caps the uncompressed size of a malicious-package feed
// document read by the host or egress process (spec 7.11).
const MaxDecodedBytes = 64 << 20

// ParseBytes decodes either plain JSON or gzipped JSON into an api.FeedDocument.
func ParseBytes(data []byte) (api.FeedDocument, error) {
	if len(data) == 0 {
		return api.FeedDocument{}, errors.New("malicious-package feed is empty")
	}
	var raw []byte
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return api.FeedDocument{}, fmt.Errorf("open gzipped feed: %w", err)
		}
		defer gr.Close()
		decoded, err := io.ReadAll(io.LimitReader(gr, MaxDecodedBytes+1))
		if err != nil {
			return api.FeedDocument{}, fmt.Errorf("read gzipped feed: %w", err)
		}
		if len(decoded) > MaxDecodedBytes {
			return api.FeedDocument{}, fmt.Errorf("decoded feed exceeds %d byte cap", MaxDecodedBytes)
		}
		raw = decoded
	} else {
		if len(data) > MaxDecodedBytes {
			return api.FeedDocument{}, fmt.Errorf("feed exceeds %d byte cap", MaxDecodedBytes)
		}
		raw = data
	}
	var doc api.FeedDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return api.FeedDocument{}, fmt.Errorf("decode malicious-package feed: %w", err)
	}
	return doc, nil
}

// EncodeGzip encodes doc as compact gzipped JSON.
func EncodeGzip(doc api.FeedDocument) ([]byte, error) {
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

// NormalizeEcosystem canonicalises an OSV ecosystem string to one of
// "npm", "PyPI", "crates.io" or "Go".
func NormalizeEcosystem(eco string) string {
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

// NormalizePackage normalises a package name according to its ecosystem's
// canonical naming rules (PEP 503 for PyPI, hyphen/underscore equivalence for
// crates.io, lowercase for npm, exact case-sensitive module path for Go).
func NormalizePackage(ecosystem, name string) string {
	n := strings.TrimSpace(name)
	switch NormalizeEcosystem(ecosystem) {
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
