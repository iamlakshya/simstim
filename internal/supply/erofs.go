package supply

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// MinReproducibleErofsVersion is the oldest erofs-utils release whose
// mkfs.erofs sorts inline xattrs and produces byte-identical tools images
// across builds (isolation spec 20.6, build facts 5.5).
const (
	MinReproducibleErofsVersion  = "1.9.3"
	defaultMkfsErofsProbeTimeout = 10 * time.Second
	erofsProbeOutputLimit        = 64 << 10
	erofsProbeWaitDelay          = 250 * time.Millisecond
)

// ParseMkfsErofsVersion extracts the dotted erofs-utils version string from the
// output of `mkfs.erofs --version` (for example "mkfs.erofs (erofs-utils) 1.8.6"
// or "mkfs.erofs 1.9.4").
func ParseMkfsErofsVersion(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		for _, tok := range strings.Fields(line) {
			cand := strings.Trim(tok, "(),;:")
			if cand == "" {
				continue
			}
			// Ignore option tokens or non-numeric words; version tokens start
			// with a digit or "v" followed by a digit.
			if cand[0] == 'v' && len(cand) > 1 && cand[1] >= '0' && cand[1] <= '9' {
				cand = cand[1:]
			}
			if cand[0] < '0' || cand[0] > '9' {
				continue
			}
			base := cand
			if i := strings.IndexAny(base, "-+"); i >= 0 {
				base = base[:i]
			}
			if isStrictDottedVersion(base) {
				return base, nil
			}
		}
	}
	return "", fmt.Errorf("repro: could not parse mkfs.erofs version from %q. Try: install erofs-utils %s or later",
		strings.TrimSpace(output), MinReproducibleErofsVersion)
}

func isStrictDottedVersion(s string) bool {
	parts, ok := ParseVersionParts(s)
	if !ok || len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && s[i] != '.' {
			return false
		}
	}
	return strings.Count(s, ".") == len(parts)-1
}

// CheckMkfsErofsVersion returns nil when version is at least
// MinReproducibleErofsVersion, or the spec 20.6 error otherwise.
func CheckMkfsErofsVersion(version string) error {
	clean := strings.TrimSpace(version)
	if clean == "" {
		return fmt.Errorf("repro: mkfs.erofs version is empty, and a reproducible tools image needs %s or later. Try: bump erofs-utils in guest/supply.lock",
			MinReproducibleErofsVersion)
	}
	if versionBelow(clean, MinReproducibleErofsVersion) {
		return fmt.Errorf("repro: mkfs.erofs is %s, and a reproducible tools image needs %s or later. Try: bump erofs-utils in guest/supply.lock",
			clean, MinReproducibleErofsVersion)
	}
	return nil
}

// CheckMkfsErofsBinary runs `<bin> --version` (defaulting to `mkfs.erofs` on
// PATH when mkfsPath is empty), parses its version and checks that it is at
// least MinReproducibleErofsVersion.
func CheckMkfsErofsBinary(ctx context.Context, mkfsPath string) (string, error) {
	return checkMkfsErofsBinary(ctx, mkfsPath, defaultMkfsErofsProbeTimeout)
}

func checkMkfsErofsBinary(ctx context.Context, mkfsPath string, fallbackTimeout time.Duration) (string, error) {
	bin := strings.TrimSpace(mkfsPath)
	if bin == "" {
		found, err := exec.LookPath("mkfs.erofs")
		if err != nil {
			return "", fmt.Errorf("repro: mkfs.erofs is not installed, and a reproducible tools image needs %s or later. Try: run guest/build-erofs.sh or install erofs-utils %s or later",
				MinReproducibleErofsVersion, MinReproducibleErofsVersion)
		}
		bin = found
	}
	runCtx := ctx
	if _, hasDeadline := runCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, fallbackTimeout)
		defer cancel()
	}
	out, err := runBoundedProbeCmd(runCtx, bin, "--version")
	if ctxErr := runCtx.Err(); ctxErr != nil {
		return "", fmt.Errorf("repro: check mkfs.erofs version: %w. Try: retry or check %s", ctxErr, bin)
	}
	if err != nil {
		return "", fmt.Errorf("repro: run %s --version: %w. Try: run guest/build-erofs.sh to build pinned erofs-utils", bin, err)
	}
	ver, err := ParseMkfsErofsVersion(out)
	if err != nil {
		return "", err
	}
	if err := CheckMkfsErofsVersion(ver); err != nil {
		return "", err
	}
	return ver, nil
}

type erofsBoundedBuf struct {
	mu    sync.Mutex
	limit int
	b     strings.Builder
}

func (b *erofsBoundedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rem := b.limit - b.b.Len(); rem > 0 {
		if len(p) > rem {
			b.b.Write(p[:rem])
		} else {
			b.b.Write(p)
		}
	}
	return len(p), nil
}

func (b *erofsBoundedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
