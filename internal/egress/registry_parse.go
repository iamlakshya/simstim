package egress

import (
	"net/url"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/feed"
)

// PackageDownload describes a single package archive download extracted from
// an intercepted registry HTTP request (spec 7.11). Metadata requests are not
// downloads and never produce a PackageDownload.
type PackageDownload struct {
	Ecosystem      string // "npm", "PyPI", "crates.io" or "Go"
	Name           string // canonical package or module name
	Version        string // package or module version
	FileName       string // exact archive filename (used for per-file PyPI upload-time)
	EscapedModule  string // Go proxy escaped module path (proxy.golang.org)
	EscapedVersion string // Go proxy escaped version string (proxy.golang.org)
}

// ParsePackageDownload maps an intercepted registry download request to its
// ecosystem, package name and version (spec 7.11). It returns ok=false for
// metadata requests, non-registry hosts and malformed paths.
func ParsePackageDownload(rawHost, canonPath, wireRawPath string) (PackageDownload, bool) {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return PackageDownload{}, false
	}
	switch host {
	case "registry.npmjs.org":
		return parseNPMDownload(canonPath, wireRawPath)
	case "files.pythonhosted.org":
		return parsePyPIDownload(canonPath)
	case "static.crates.io":
		return parseStaticCratesDownload(canonPath)
	case "crates.io":
		return parseCratesAPIDownload(canonPath)
	case "proxy.golang.org":
		return parseGoProxyDownload(canonPath)
	default:
		return PackageDownload{}, false
	}
}

func parseNPMDownload(canonPath, wireRawPath string) (PackageDownload, bool) {
	p := wireRawPath
	if p == "" {
		p = canonPath
	}
	// Strip query if any caller passed a raw URI directly.
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if !strings.HasPrefix(p, "/") {
		return PackageDownload{}, false
	}
	// Decode valid percent-escapes (such as %40, %2f/%2F, %2d/%2D) before
	// splitting on "/-/", so encoded separators (e.g. /@scope%2Fpkg/%2d/...)
	// or encoded package names cannot bypass feed or age gates.
	decoded, err := url.PathUnescape(p)
	if err != nil || !strings.HasPrefix(decoded, "/") ||
		strings.ContainsAny(decoded, "\\\x00") || strings.Contains(decoded, "//") {
		return PackageDownload{}, false
	}
	pkgName, decodedFile, ok := strings.Cut(decoded[1:], "/-/")
	if !ok || pkgName == "" || decodedFile == "" ||
		strings.HasPrefix(pkgName, "/") || strings.HasSuffix(pkgName, "/") {
		return PackageDownload{}, false
	}
	var shortName string
	if strings.HasPrefix(pkgName, "@") {
		scope, name, hasSlash := strings.Cut(pkgName, "/")
		if !hasSlash || len(scope) < 2 || scope == "@." || scope == "@.." ||
			name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
			return PackageDownload{}, false
		}
		shortName = name
	} else {
		if strings.Contains(pkgName, "/") || pkgName == "." || pkgName == ".." {
			return PackageDownload{}, false
		}
		shortName = pkgName
	}

	if !strings.HasSuffix(decodedFile, ".tgz") {
		return PackageDownload{}, false
	}
	baseFile := path.Base(decodedFile)
	if baseFile == "" || baseFile == "." || baseFile == ".." || !strings.HasSuffix(baseFile, ".tgz") {
		return PackageDownload{}, false
	}
	stem := strings.TrimSuffix(baseFile, ".tgz")
	var version string
	if after, matched := strings.CutPrefix(stem, shortName+"-"); matched {
		version = after
	} else if after, matched := strings.CutPrefix(stem, pkgName+"-"); matched {
		version = after
	} else {
		return PackageDownload{}, false
	}
	if version == "" || strings.ContainsAny(version, "/\\") {
		return PackageDownload{}, false
	}
	return PackageDownload{
		Ecosystem: "npm",
		Name:      pkgName,
		Version:   version,
		FileName:  baseFile,
	}, true
}

func parsePyPIDownload(canonPath string) (PackageDownload, bool) {
	if !strings.HasPrefix(canonPath, "/packages/") {
		return PackageDownload{}, false
	}
	if strings.HasSuffix(canonPath, "/") {
		return PackageDownload{}, false
	}
	file := path.Base(canonPath)
	if file == "" || file == "." || file == ".." || strings.Contains(file, "/") {
		return PackageDownload{}, false
	}
	lower := strings.ToLower(file)
	if strings.HasSuffix(lower, ".whl") {
		stem := file[:len(file)-4]
		parts := strings.Split(stem, "-")
		// PEP 427: {distribution}-{version}(-{build})?-{python}-{abi}-{platform}
		if len(parts) < 5 || parts[0] == "" || parts[1] == "" {
			return PackageDownload{}, false
		}
		normName := feed.NormalizePEP503(parts[0])
		if normName == "" {
			return PackageDownload{}, false
		}
		return PackageDownload{
			Ecosystem: "PyPI",
			Name:      normName,
			Version:   parts[1],
			FileName:  file,
		}, true
	}
	var stem string
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		stem = file[:len(file)-7]
	case strings.HasSuffix(lower, ".tar.bz2"):
		stem = file[:len(file)-8]
	case strings.HasSuffix(lower, ".tgz"):
		stem = file[:len(file)-4]
	case strings.HasSuffix(lower, ".zip"):
		stem = file[:len(file)-4]
	default:
		return PackageDownload{}, false
	}
	rawName, version, ok := splitPyPISdistNameVersion(stem)
	if !ok {
		return PackageDownload{}, false
	}
	normName := feed.NormalizePEP503(rawName)
	if normName == "" {
		return PackageDownload{}, false
	}
	return PackageDownload{
		Ecosystem: "PyPI",
		Name:      normName,
		Version:   version,
		FileName:  file,
	}, true
}

// splitPyPISdistNameVersion splits a PyPI sdist stem such as "requests-2.32.3"
// or "my-pkg-1.0-beta1" into distribution name and version.
func splitPyPISdistNameVersion(stem string) (name, version string, ok bool) {
	if stem == "" {
		return "", "", false
	}
	best := -1
	for i := len(stem) - 1; i >= 1; i-- {
		if stem[i] != '-' || i+1 >= len(stem) {
			continue
		}
		next := stem[i+1]
		if next >= '0' && next <= '9' {
			// If a hyphen-digit suffix follows an earlier dotted version
			// (e.g. "pkg-1.2.3-1"), keep scanning left to capture "1.2.3-1".
			if best >= 0 && looksLikeDottedVersion(stem[i+1:best]) {
				best = i
				continue
			}
			if best < 0 {
				best = i
				// Check whether the segment immediately before i is itself a
				// dotted version (handled on the next outer match).
			}
		}
	}
	if best <= 0 || best+1 >= len(stem) {
		return "", "", false
	}
	return stem[:best], stem[best+1:], true
}

func looksLikeDottedVersion(s string) bool {
	return len(s) >= 3 && s[0] >= '0' && s[0] <= '9' && strings.ContainsRune(s, '.')
}

func parseStaticCratesDownload(canonPath string) (PackageDownload, bool) {
	rest, ok := strings.CutPrefix(canonPath, "/crates/")
	if !ok {
		return PackageDownload{}, false
	}
	name, file, ok := strings.Cut(rest, "/")
	if !ok || name == "" || file == "" || strings.Contains(file, "/") || !strings.HasSuffix(file, ".crate") {
		return PackageDownload{}, false
	}
	stem := strings.TrimSuffix(file, ".crate")
	version, ok := strings.CutPrefix(stem, name+"-")
	if !ok || version == "" {
		return PackageDownload{}, false
	}
	return PackageDownload{
		Ecosystem: "crates.io",
		Name:      name,
		Version:   version,
		FileName:  file,
	}, true
}

func parseCratesAPIDownload(canonPath string) (PackageDownload, bool) {
	rest, ok := strings.CutPrefix(canonPath, "/api/v1/crates/")
	if !ok {
		return PackageDownload{}, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] != "download" {
		return PackageDownload{}, false
	}
	return PackageDownload{
		Ecosystem: "crates.io",
		Name:      parts[0],
		Version:   parts[1],
		FileName:  parts[0] + "-" + parts[1] + ".crate",
	}, true
}

func parseGoProxyDownload(canonPath string) (PackageDownload, bool) {
	if !strings.HasPrefix(canonPath, "/") {
		return PackageDownload{}, false
	}
	escMod, file, ok := strings.Cut(canonPath[1:], "/@v/")
	if !ok || escMod == "" || file == "" || strings.Contains(file, "/") || !strings.HasSuffix(file, ".zip") {
		return PackageDownload{}, false
	}
	escVer := strings.TrimSuffix(file, ".zip")
	if escVer == "" {
		return PackageDownload{}, false
	}
	modPath, ok := unescapeGoProxyPath(escMod)
	if !ok || modPath == "" {
		return PackageDownload{}, false
	}
	ver, ok := unescapeGoProxyPath(escVer)
	if !ok || ver == "" {
		return PackageDownload{}, false
	}
	return PackageDownload{
		Ecosystem:      "Go",
		Name:           modPath,
		Version:        ver,
		FileName:       file,
		EscapedModule:  escMod,
		EscapedVersion: escVer,
	}, true
}

// unescapeGoProxyPath decodes proxy.golang.org !-escaping ("!a" -> "A") per
// Go module proxy encoding rules.
func unescapeGoProxyPath(s string) (string, bool) {
	if !strings.ContainsRune(s, '!') {
		return s, true
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '!' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		next := s[i+1]
		if next < 'a' || next > 'z' {
			return "", false
		}
		b.WriteByte(next - 'a' + 'A')
		i++
	}
	return b.String(), true
}

// DetectPackageManagerUA reports whether userAgent identifies one of the
// package managers named in spec 7.11 (npm, pnpm, yarn, bun, pip, uv).
func DetectPackageManagerUA(userAgent string) (string, bool) {
	if userAgent == "" {
		return "", false
	}
	lower := strings.ToLower(userAgent)
	// Match on whitespace- or separator-delimited product tokens so strings
	// such as "my-npm-docs/1.0" do not false-positive.
	for tok := range strings.FieldsSeq(lower) {
		prod, _, hasSlash := strings.Cut(tok, "/")
		if !hasSlash {
			continue
		}
		prod = strings.TrimLeft(prod, "(")
		switch prod {
		case "npm", "pnpm", "yarn", "bun", "pip", "uv":
			return prod, true
		}
	}
	return "", false
}

// IsArchivePath reports whether canonPath looks like a package archive fetch
// (spec 7.11: .tgz, .tar.gz, .zip, .whl, or a path containing /tarball/,
// /tar.gz/, /zipball/ or /zip/).
func IsArchivePath(canonPath string) bool {
	lower := strings.ToLower(canonPath)
	for _, suf := range []string{".tgz", ".tar.gz", ".zip", ".whl"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return strings.Contains(lower, "/tarball/") ||
		strings.Contains(lower, "/tar.gz/") ||
		strings.Contains(lower, "/zipball/") ||
		strings.Contains(lower, "/zip/")
}

// IsRegistryDownloadHost reports whether host is one of the trusted package
// registry hosts allowed to serve package archives (spec 7.11).
func IsRegistryDownloadHost(rawHost string) bool {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	switch host {
	case "registry.npmjs.org",
		"files.pythonhosted.org",
		"pypi.org",
		"static.crates.io",
		"crates.io",
		"proxy.golang.org",
		"rubygems.org":
		return true
	default:
		return false
	}
}
