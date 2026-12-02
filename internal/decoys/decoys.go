// Package decoys holds the embedded decoy credential table, path validation
// and fresh per-start credential generation for walled sessions (spec 21.7).
package decoys

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
	"path"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"
)

//go:embed decoys.toml
var decoysTOML []byte

// ChecksumGitHubCRC32 fills the final 6 base62 characters of a token with
// the zero-padded base62 CRC-32 (IEEE) checksum of the random prefix body,
// matching GitHub's token format so offline secret scanners accept the decoy.
const ChecksumGitHubCRC32 = "github-crc32-base62"

const githubBase62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Spec describes one decoy credential file from decoys.toml (spec 21.7).
type Spec struct {
	Name     string      `toml:"name" json:"name"`
	Path     string      `toml:"path" json:"path"`
	Source   string      `toml:"source" json:"source"`
	Hosts    []string    `toml:"hosts" json:"hosts"`
	Template string      `toml:"template" json:"template"`
	Values   []ValueSpec `toml:"values" json:"values"`
}

// ValueSpec defines how one random decoy value is generated.
type ValueSpec struct {
	Key      string `toml:"key" json:"key"`
	Prefix   string `toml:"prefix" json:"prefix"`
	Length   int    `toml:"length" json:"length"`
	Alphabet string `toml:"alphabet" json:"alphabet"`
	Checksum string `toml:"checksum,omitempty" json:"checksum,omitempty"`
}

// Generated holds the fresh per-start file and secret values for one decoy.
type Generated struct {
	Name    string
	RelPath string
	Content string
	Values  []string
	Hosts   []string
}

type decoysFile struct {
	Decoys []Spec `toml:"decoys"`
}

// Specs parses and returns a fresh copy of the embedded decoy table from
// decoys.toml.
func Specs() ([]Spec, error) {
	return parseTOML(decoysTOML)
}

// Paths returns every relative path under guest $HOME listed in decoys.toml.
func Paths() ([]string, error) {
	list, err := Specs()
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d.Path
	}
	return out, nil
}

// ValidateRelPath checks that rel is a clean, relative file path under guest
// $HOME with no traversal segments.
func ValidateRelPath(rel string) (string, error) {
	const useHomeHint = "Use a relative path under home."
	const noDotsHint = "Avoid empty, dot or parent segments."
	raw := strings.TrimSpace(rel)
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("decoys: invalid decoy path %q. Try: %s", rel, useHomeHint)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("decoys: invalid decoy path %q. Try: %s", rel, noDotsHint)
		}
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("decoys: invalid decoy path %q. Try: %s", rel, useHomeHint)
	}
	return clean, nil
}

// Generate creates fresh random decoy values and rendered files for every row
// in decoys.toml using crypto/rand (isolation spec 21.7).
func Generate() ([]Generated, error) {
	specs, err := Specs()
	if err != nil {
		return nil, err
	}
	out := make([]Generated, 0, len(specs))
	for _, spec := range specs {
		gen, err := generateOne(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, gen)
	}
	return out, nil
}

func generateOne(spec Spec) (Generated, error) {
	content := spec.Template
	vals := make([]string, 0, len(spec.Values))
	for _, vs := range spec.Values {
		v, err := generateValue(vs)
		if err != nil {
			return Generated{}, fmt.Errorf("decoys: generate %s.%s: %w", spec.Name, vs.Key, err)
		}
		vals = append(vals, v)
		content = strings.ReplaceAll(content, "{"+vs.Key+"}", v)
	}
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return Generated{
		Name:    spec.Name,
		RelPath: spec.Path,
		Content: content,
		Values:  vals,
		Hosts:   append([]string(nil), spec.Hosts...),
	}, nil
}

func generateValue(vs ValueSpec) (string, error) {
	if vs.Length <= 0 || len(vs.Alphabet) == 0 {
		return "", errors.New("length and alphabet must be non-empty")
	}
	if vs.Checksum == ChecksumGitHubCRC32 {
		if vs.Length <= 6 {
			return "", errors.New("github-crc32-base62 length must exceed 6")
		}
		body, err := randomFromAlphabet(vs.Alphabet, vs.Length-6)
		if err != nil {
			return "", err
		}
		sum := crc32.ChecksumIEEE([]byte(body))
		return vs.Prefix + body + encodeBase62Fixed(sum, 6), nil
	}
	if vs.Checksum != "" {
		return "", fmt.Errorf("unknown checksum %q", vs.Checksum)
	}
	body, err := randomFromAlphabet(vs.Alphabet, vs.Length)
	if err != nil {
		return "", err
	}
	return vs.Prefix + body, nil
}

func randomFromAlphabet(alphabet string, length int) (string, error) {
	maxN := big.NewInt(int64(len(alphabet)))
	var b strings.Builder
	b.Grow(length)
	for range length {
		n, err := rand.Int(rand.Reader, maxN)
		if err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String(), nil
}

func encodeBase62Fixed(v uint32, width int) string {
	buf := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		buf[i] = githubBase62Alphabet[v%62]
		v /= 62
	}
	return string(buf)
}

func parseTOML(raw []byte) ([]Spec, error) {
	var doc decoysFile
	dec := tomlv2.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decoys: parse decoys.toml: %w", err)
	}
	if err := validateSpecs(doc.Decoys); err != nil {
		return nil, err
	}
	return doc.Decoys, nil
}

func validateSpecs(list []Spec) error {
	if len(list) == 0 {
		return errors.New("decoys: decoys.toml contains no decoys")
	}
	seenName := make(map[string]bool, len(list))
	seenPath := make(map[string]bool, len(list))
	for i := range list {
		d := &list[i]
		if d.Name == "" || d.Source == "" || d.Template == "" || len(d.Values) == 0 {
			return fmt.Errorf("decoys: decoys.toml entry %q missing required fields", d.Name)
		}
		if seenName[d.Name] {
			return fmt.Errorf("decoys: decoys.toml duplicate decoy name %q", d.Name)
		}
		seenName[d.Name] = true
		clean, err := ValidateRelPath(d.Path)
		if err != nil {
			return err
		}
		if seenPath[clean] {
			return fmt.Errorf("decoys: decoys.toml duplicate decoy path %q", clean)
		}
		seenPath[clean] = true
		d.Path = clean
		seenKey := make(map[string]bool, len(d.Values))
		for _, vs := range d.Values {
			if vs.Key == "" || vs.Length <= 0 || vs.Alphabet == "" {
				return fmt.Errorf("decoys: decoys.toml %q has invalid value spec %q", d.Name, vs.Key)
			}
			if seenKey[vs.Key] {
				return fmt.Errorf("decoys: decoys.toml %q has duplicate value key %q", d.Name, vs.Key)
			}
			seenKey[vs.Key] = true
			switch vs.Checksum {
			case "":
			case ChecksumGitHubCRC32:
				if vs.Length <= 6 {
					return fmt.Errorf("decoys: decoys.toml %q value %q: %s length must exceed 6", d.Name, vs.Key, ChecksumGitHubCRC32)
				}
			default:
				return fmt.Errorf("decoys: decoys.toml %q value %q: unknown checksum %q", d.Name, vs.Key, vs.Checksum)
			}
			if !strings.Contains(d.Template, "{"+vs.Key+"}") {
				return fmt.Errorf("decoys: decoys.toml %q template missing placeholder {%s}", d.Name, vs.Key)
			}
		}
	}
	return nil
}
