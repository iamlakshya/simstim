package agents

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestPinnedReleasesAreValid(t *testing.T) {
	// Decision 0061: first-class agents (claude, codex), plus opencode, gemini,
	// amp, goose, copilot, droid and kimi carry pinned, verified releases for
	// linux/amd64 and arm64.
	wantPinned := []string{"claude", "codex", "opencode", "gemini", "amp", "goose", "copilot", "droid", "kimi"}
	for _, kind := range wantPinned {
		a, ok := Find(kind)
		if !ok {
			t.Fatalf("agent %q missing from Table", kind)
		}
		if a.Release == nil {
			t.Fatalf("agent %q has nil Release", kind)
		}
	}

	for _, a := range Table {
		if a.Release == nil {
			continue
		}
		r := a.Release
		if strings.TrimSpace(r.Version) == "" {
			t.Errorf("%s: empty Release.Version", a.Kind)
		}
		if r.BinaryName("") == "" || !slices.Contains(a.Binaries, r.BinaryName("")) {
			t.Errorf("%s: Release.Binary %q must be in agent Binaries %v", a.Kind, r.Binary, a.Binaries)
		}
		switch r.Format {
		case ReleaseBinary, ReleaseTarGz, ReleaseNPM:
		default:
			t.Errorf("%s: unsupported Release.Format %q", a.Kind, r.Format)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			asset, ok := r.AssetFor("linux", arch)
			if !ok {
				t.Errorf("%s: missing pinned release asset for linux/%s", a.Kind, arch)
				continue
			}
			validateReleaseAsset(t, a.Kind, arch, r.Format, asset)
		}
	}

	hexes := PinnedSHA256Hexes()
	if len(hexes) < 17 {
		t.Errorf("PinnedSHA256Hexes() = %d digests, want at least 17", len(hexes))
	}
}

func validateReleaseAsset(t *testing.T, kind, arch string, format ReleaseFormat, asset ReleaseAsset) {
	t.Helper()
	u, err := url.Parse(asset.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		t.Errorf("%s (%s): URL %q must be HTTPS", kind, arch, asset.URL)
	}
	if len(asset.SHA256) != 64 || strings.ToLower(asset.SHA256) != asset.SHA256 {
		t.Errorf("%s (%s): SHA256 %q must be 64 lowercase hex chars", kind, arch, asset.SHA256)
	} else if _, err := hex.DecodeString(asset.SHA256); err != nil {
		t.Errorf("%s (%s): invalid SHA256 hex %q: %v", kind, arch, asset.SHA256, err)
	}
	if asset.Size <= 0 {
		t.Errorf("%s (%s): Size = %d, want > 0", kind, arch, asset.Size)
	}
	if format == ReleaseTarGz && strings.TrimSpace(asset.ArchiveMember) == "" {
		t.Errorf("%s (%s): tar.gz release missing ArchiveMember", kind, arch)
	}
	if format == ReleaseNPM {
		if strings.TrimSpace(asset.Entrypoint) == "" {
			t.Errorf("%s (%s): npm release missing Entrypoint", kind, arch)
		}
		if !strings.HasPrefix(asset.Integrity, "sha512-") {
			t.Errorf("%s (%s): npm release missing sha512 SRI integrity (%q)", kind, arch, asset.Integrity)
		}
	}
	if asset.Integrity != "" {
		b64, ok := strings.CutPrefix(asset.Integrity, "sha512-")
		if !ok {
			t.Errorf("%s (%s): integrity %q must use sha512-", kind, arch, asset.Integrity)
		} else if raw, err := base64.StdEncoding.DecodeString(b64); err != nil || len(raw) != 64 {
			t.Errorf("%s (%s): invalid sha512 base64 integrity %q (len=%d, err=%v)", kind, arch, asset.Integrity, len(raw), err)
		}
	}
}
