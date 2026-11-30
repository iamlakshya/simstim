package proto

import (
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
	"path"
	"strconv"
	"strings"
	"sync"
)

//go:embed decoys.toml
var decoysTOML []byte

// DecoyChecksumGitHubCRC32 fills the final 6 base62 characters of a token with
// the zero-padded base62 CRC-32 (IEEE) checksum of the random prefix body,
// matching GitHub's token format so offline secret scanners accept the decoy.
const DecoyChecksumGitHubCRC32 = "github-crc32-base62"

const githubBase62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// DecoySpec describes one decoy credential file from decoys.toml (spec 21.7).
type DecoySpec struct {
	Name     string           `toml:"name" json:"name"`
	Path     string           `toml:"path" json:"path"`
	Source   string           `toml:"source" json:"source"`
	Hosts    []string         `toml:"hosts" json:"hosts"`
	Template string           `toml:"template" json:"template"`
	Values   []DecoyValueSpec `toml:"values" json:"values"`
}

// DecoyValueSpec defines how one random decoy value is generated.
type DecoyValueSpec struct {
	Key      string `toml:"key" json:"key"`
	Prefix   string `toml:"prefix" json:"prefix"`
	Length   int    `toml:"length" json:"length"`
	Alphabet string `toml:"alphabet" json:"alphabet"`
	Checksum string `toml:"checksum,omitempty" json:"checksum,omitempty"`
}

// DecoyFile is one rendered decoy credential file sent from the supervisor to
// guest init at session start (never stored on disk by the trusted side).
type DecoyFile struct {
	Name    string `json:"name"`
	RelPath string `json:"rel_path"`
	Content string `json:"content"`
}

// GeneratedDecoy holds the fresh per-start file and secret values for one decoy.
type GeneratedDecoy struct {
	Name    string
	RelPath string
	Content string
	Values  []string
	Hosts   []string
}

var (
	decoysOnce   sync.Once
	parsedDecoys []DecoySpec
	errDecoys    error
)

// Decoys returns a defensive copy of the embedded decoy table from decoys.toml.
func Decoys() ([]DecoySpec, error) {
	decoysOnce.Do(func() {
		parsedDecoys, errDecoys = parseDecoysTOML(string(decoysTOML))
	})
	if errDecoys != nil {
		return nil, errDecoys
	}
	out := make([]DecoySpec, len(parsedDecoys))
	for i, d := range parsedDecoys {
		d.Hosts = append([]string(nil), d.Hosts...)
		d.Values = append([]DecoyValueSpec(nil), d.Values...)
		out[i] = d
	}
	return out, nil
}

// DecoyPaths returns every relative path under guest $HOME listed in decoys.toml.
func DecoyPaths() ([]string, error) {
	list, err := Decoys()
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d.Path
	}
	return out, nil
}

// ValidateDecoyRelPath checks that rel is a clean, relative file path under
// guest $HOME with no traversal segments.
func ValidateDecoyRelPath(rel string) (string, error) {
	raw := strings.TrimSpace(rel)
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("proto: invalid decoy path %q. Try: use a relative path under home", rel)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("proto: invalid decoy path %q. Try: avoid empty, dot or parent segments", rel)
		}
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("proto: invalid decoy path %q. Try: use a relative path under home", rel)
	}
	return clean, nil
}

// GenerateDecoys creates fresh random decoy values and rendered files for every
// row in decoys.toml using crypto/rand (isolation spec 21.7).
func GenerateDecoys() ([]GeneratedDecoy, error) {
	specs, err := Decoys()
	if err != nil {
		return nil, err
	}
	out := make([]GeneratedDecoy, 0, len(specs))
	for _, spec := range specs {
		gen, err := generateOneDecoy(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, gen)
	}
	return out, nil
}

func generateOneDecoy(spec DecoySpec) (GeneratedDecoy, error) {
	content := spec.Template
	vals := make([]string, 0, len(spec.Values))
	for _, vs := range spec.Values {
		v, err := generateDecoyValue(vs)
		if err != nil {
			return GeneratedDecoy{}, fmt.Errorf("proto: generate decoy %s.%s: %w", spec.Name, vs.Key, err)
		}
		vals = append(vals, v)
		content = strings.ReplaceAll(content, "{"+vs.Key+"}", v)
	}
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return GeneratedDecoy{
		Name:    spec.Name,
		RelPath: spec.Path,
		Content: content,
		Values:  vals,
		Hosts:   append([]string(nil), spec.Hosts...),
	}, nil
}

func generateDecoyValue(vs DecoyValueSpec) (string, error) {
	if vs.Length <= 0 || len(vs.Alphabet) == 0 {
		return "", errors.New("length and alphabet must be non-empty")
	}
	if vs.Checksum == DecoyChecksumGitHubCRC32 {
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

// parseDecoysTOML parses the embedded decoys.toml without third-party imports
// so internal/proto stays a stdlib-only leaf package.
func parseDecoysTOML(raw string) ([]DecoySpec, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var decoys []DecoySpec
	var cur *DecoySpec
	var curVal *DecoyValueSpec

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[[decoys]]":
			decoys = append(decoys, DecoySpec{})
			cur = &decoys[len(decoys)-1]
			curVal = nil
			continue
		case "[[decoys.values]]":
			if cur == nil {
				return nil, fmt.Errorf("proto: decoys.toml line %d: [[decoys.values]] before [[decoys]]", i+1)
			}
			cur.Values = append(cur.Values, DecoyValueSpec{})
			curVal = &cur.Values[len(cur.Values)-1]
			continue
		}
		key, rhs, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("proto: decoys.toml line %d: expected key = value", i+1)
		}
		key = strings.TrimSpace(key)
		rhs = strings.TrimSpace(rhs)
		if curVal != nil {
			if err := applyDecoyValueField(curVal, key, rhs); err != nil {
				return nil, fmt.Errorf("proto: decoys.toml line %d: %w", i+1, err)
			}
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("proto: decoys.toml line %d: key %q outside [[decoys]]", i+1, key)
		}
		nextIdx, err := applyDecoyField(cur, key, rhs, lines, i)
		if err != nil {
			return nil, fmt.Errorf("proto: decoys.toml line %d: %w", i+1, err)
		}
		i = nextIdx
	}
	if err := validateDecoySpecs(decoys); err != nil {
		return nil, err
	}
	return decoys, nil
}

func applyDecoyField(d *DecoySpec, key, rhs string, lines []string, lineIdx int) (int, error) {
	switch key {
	case "name":
		v, err := parseTOMLString(rhs)
		d.Name = v
		return lineIdx, err
	case "path":
		v, err := parseTOMLString(rhs)
		d.Path = v
		return lineIdx, err
	case "source":
		v, err := parseTOMLString(rhs)
		d.Source = v
		return lineIdx, err
	case "hosts":
		list, err := parseTOMLStringList(rhs)
		d.Hosts = list
		return lineIdx, err
	case "template":
		if strings.HasPrefix(rhs, `"""`) {
			return parseTOMLMultiline(&d.Template, rhs, lines, lineIdx)
		}
		v, err := parseTOMLString(rhs)
		d.Template = v
		return lineIdx, err
	default:
		return lineIdx, fmt.Errorf("unknown [[decoys]] key %q", key)
	}
}

func applyDecoyValueField(vs *DecoyValueSpec, key, rhs string) error {
	switch key {
	case "key":
		v, err := parseTOMLString(rhs)
		vs.Key = v
		return err
	case "prefix":
		v, err := parseTOMLString(rhs)
		vs.Prefix = v
		return err
	case "alphabet":
		v, err := parseTOMLString(rhs)
		vs.Alphabet = v
		return err
	case "checksum":
		v, err := parseTOMLString(rhs)
		vs.Checksum = v
		return err
	case "length":
		n, err := strconv.Atoi(strings.TrimSpace(rhs))
		if err != nil {
			return fmt.Errorf("invalid length %q: %w", rhs, err)
		}
		vs.Length = n
		return nil
	default:
		return fmt.Errorf("unknown [[decoys.values]] key %q", key)
	}
}

func parseTOMLString(rhs string) (string, error) {
	v, err := strconv.Unquote(strings.TrimSpace(rhs))
	if err != nil {
		return "", fmt.Errorf("invalid string %q: %w", rhs, err)
	}
	return v, nil
}

func parseTOMLStringList(rhs string) ([]string, error) {
	s := strings.TrimSpace(rhs)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected [...] list, got %q", rhs)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := parseTOMLString(p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseTOMLMultiline(dst *string, rhs string, lines []string, lineIdx int) (int, error) {
	rest := strings.TrimPrefix(rhs, `"""`)
	if before, ok := strings.CutSuffix(rest, `"""`); ok && rest != "" {
		*dst = before
		return lineIdx, nil
	}
	var body []string
	if rest != "" {
		body = append(body, rest)
	}
	for j := lineIdx + 1; j < len(lines); j++ {
		if before, ok := strings.CutSuffix(lines[j], `"""`); ok {
			if before != "" {
				body = append(body, before)
			}
			*dst = strings.Join(body, "\n") + "\n"
			return j, nil
		}
		body = append(body, lines[j])
	}
	return lineIdx, errors.New("unterminated multiline string")
}

func validateDecoySpecs(list []DecoySpec) error {
	if len(list) == 0 {
		return errors.New("proto: decoys.toml contains no decoys")
	}
	seenName := make(map[string]bool, len(list))
	seenPath := make(map[string]bool, len(list))
	for i := range list {
		d := &list[i]
		if d.Name == "" || d.Source == "" || d.Template == "" || len(d.Values) == 0 {
			return fmt.Errorf("proto: decoys.toml entry %q missing required fields", d.Name)
		}
		if seenName[d.Name] {
			return fmt.Errorf("proto: decoys.toml duplicate decoy name %q", d.Name)
		}
		seenName[d.Name] = true
		clean, err := ValidateDecoyRelPath(d.Path)
		if err != nil {
			return err
		}
		if seenPath[clean] {
			return fmt.Errorf("proto: decoys.toml duplicate decoy path %q", clean)
		}
		seenPath[clean] = true
		d.Path = clean
		for _, vs := range d.Values {
			if vs.Key == "" || vs.Length <= 0 || vs.Alphabet == "" {
				return fmt.Errorf("proto: decoys.toml %q has invalid value spec %q", d.Name, vs.Key)
			}
			if !strings.Contains(d.Template, "{"+vs.Key+"}") {
				return fmt.Errorf("proto: decoys.toml %q template missing placeholder {%s}", d.Name, vs.Key)
			}
		}
	}
	return nil
}
