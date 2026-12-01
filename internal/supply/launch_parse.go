package supply

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Semver represents a strict Semantic Versioning 2.0.0 version number.
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease []string
}

func invalidSemverError(raw string) error {
	return fmt.Errorf("supply: invalid semantic version %q. Try: use a SemVer 2.0.0 version without a leading \"v\" such as 0.6.0", raw)
}

// ParseSemver parses a strict SemVer 2.0.0 string without a leading "v".
func ParseSemver(raw string) (Semver, error) {
	if raw == "" || strings.HasPrefix(raw, "v") || strings.TrimSpace(raw) != raw {
		return Semver{}, invalidSemverError(raw)
	}
	core := raw
	if before, build, hasBuild := strings.Cut(core, "+"); hasBuild {
		if before == "" || !validSemverBuild(build) {
			return Semver{}, invalidSemverError(raw)
		}
		core = before
	}
	var pre []string
	if before, after, hasPre := strings.Cut(core, "-"); hasPre {
		parts, ok := parseSemverPrerelease(after)
		if !ok {
			return Semver{}, invalidSemverError(raw)
		}
		pre = parts
		core = before
	}
	vals, ok := parseSemverCore(core)
	if !ok {
		return Semver{}, invalidSemverError(raw)
	}
	return Semver{Major: vals[0], Minor: vals[1], Patch: vals[2], Prerelease: pre}, nil
}

func parseSemverPrerelease(after string) ([]string, bool) {
	if after == "" {
		return nil, false
	}
	parts := strings.Split(after, ".")
	for _, p := range parts {
		if p == "" || (isASCIIAllDigits(p) && len(p) > 1 && p[0] == '0') {
			return nil, false
		}
		for i := range len(p) {
			if !isSemverPreChar(p[i]) {
				return nil, false
			}
		}
	}
	return parts, true
}

func validSemverBuild(build string) bool {
	if build == "" {
		return false
	}
	for _, p := range strings.Split(build, ".") {
		if p == "" {
			return false
		}
		for i := range len(p) {
			if !isSemverPreChar(p[i]) {
				return false
			}
		}
	}
	return true
}

func isSemverPreChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-'
}

func parseSemverCore(core string) ([3]int, bool) {
	var vals [3]int
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return vals, false
	}
	for i, s := range nums {
		if !isASCIIAllDigits(s) || (len(s) > 1 && s[0] == '0') {
			return vals, false
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return vals, false
		}
		vals[i] = n
	}
	return vals, true
}

func isASCIIAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareSemver compares two strict semantic versions (a vs b). It returns -1
// if a < b, 0 if a == b, and +1 if a > b.
func CompareSemver(a, b string) (int, error) {
	sa, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	sb, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	return compareParsedSemver(sa, sb), nil
}

func compareParsedSemver(a, b Semver) int {
	if c := cmp.Compare(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Patch, b.Patch); c != 0 {
		return c
	}
	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}
	for i := 0; i < len(a.Prerelease) && i < len(b.Prerelease); i++ {
		pa, pb := a.Prerelease[i], b.Prerelease[i]
		if pa == pb {
			continue
		}
		aNum, bNum := isASCIIAllDigits(pa), isASCIIAllDigits(pb)
		switch {
		case aNum && bNum:
			// parseSemverPrerelease rejects leading zeros on numeric
			// identifiers, so length followed by lexical order gives exact
			// arbitrary-precision ordering without integer overflow.
			if c := cmp.Compare(len(pa), len(pb)); c != 0 {
				return c
			}
			return cmp.Compare(pa, pb)
		case aNum:
			return -1
		case bNum:
			return 1
		default:
			return cmp.Compare(pa, pb)
		}
	}
	return cmp.Compare(len(a.Prerelease), len(b.Prerelease))
}

// IsLowerSHA256Hex reports whether s is strictly 64 lower-case hex characters
// (isolation spec 21.9).
func IsLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHex := c >= 'a' && c <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

// RejectDuplicateJSONObjectKeys checks that raw is a single JSON object whose
// keys at every nesting level are canonical lower-case ASCII ([a-z0-9_]) with
// no exact or case-folded duplicates. Enforcing lower-case ASCII keys before
// encoding/json.Decoder prevents case-insensitive or Unicode-folded field
// shadowing (such as "Op" or "\u017fession") from bypassing strict parsing.
func RejectDuplicateJSONObjectKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON token: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("expected a JSON object")
	}
	if err := checkUniqueObjectKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing tokens")
	}
	return nil
}

func isCanonicalLowerASCIIKey(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func checkUniqueObjectKeys(dec *json.Decoder) error {
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON key: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("expected object key")
		}
		if !isCanonicalLowerASCIIKey(key) {
			return fmt.Errorf("non-canonical JSON field %q", key)
		}
		folded := strings.ToLower(key)
		if _, dup := seen[folded]; dup {
			return fmt.Errorf("duplicate JSON field %q", key)
		}
		seen[folded] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON value: %w", err)
		}
		if d, ok := valTok.(json.Delim); ok {
			if err := skipOrCheckComposite(dec, d); err != nil {
				return err
			}
		}
	}
	end, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON object end: %w", err)
	}
	if d, ok := end.(json.Delim); !ok || d != '}' {
		return errors.New("unterminated JSON object")
	}
	return nil
}

func skipOrCheckComposite(dec *json.Decoder, open json.Delim) error {
	if open == '{' {
		return checkUniqueObjectKeys(dec)
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON element: %w", err)
		}
		if d, ok := tok.(json.Delim); ok {
			if err := skipOrCheckComposite(dec, d); err != nil {
				return err
			}
		}
	}
	end, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON array end: %w", err)
	}
	if d, ok := end.(json.Delim); !ok || d != ']' {
		return errors.New("unterminated JSON array")
	}
	return nil
}
