// Package semver parses and compares strict Semantic Versioning 2.0.0 strings
// (without a leading "v") backed by golang.org/x/mod/semver.
package semver

import (
	"fmt"
	"strconv"
	"strings"

	xsemver "golang.org/x/mod/semver"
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

// Parse parses a strict SemVer 2.0.0 string without a leading "v".
func Parse(raw string) (Semver, error) {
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
	if !xsemver.IsValid("v" + raw) {
		return Semver{}, invalidSemverError(raw)
	}
	return Semver{Major: vals[0], Minor: vals[1], Patch: vals[2], Prerelease: pre}, nil
}

// Compare compares two strict semantic versions (a vs b) using
// golang.org/x/mod/semver after strict SemVer 2.0.0 validation. It returns -1
// if a < b, 0 if a == b, and +1 if a > b.
func Compare(a, b string) (int, error) {
	if _, err := Parse(a); err != nil {
		return 0, err
	}
	if _, err := Parse(b); err != nil {
		return 0, err
	}
	return xsemver.Compare("v"+a, "v"+b), nil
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
