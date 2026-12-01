package host

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	// pinnedAgentFetchTimeout bounds fetching and verifying a pinned agent
	// release on walled session start.
	pinnedAgentFetchTimeout = 5 * time.Minute
	// pinnedAgentLockTimeout bounds waiting for another concurrent session start
	// downloading the same artefact digest.
	pinnedAgentLockTimeout = 5 * time.Minute
)

// PinnedAgent is a verified, content-addressed agent release ready to be
// mounted read-only into a walled session (decision 0061).
type PinnedAgent struct {
	Kind       string
	Version    string
	Format     agents.ReleaseFormat
	BinaryName string
	SHA256     string
	// BinaryPath is the verified host path of the executable (or read-only
	// launcher wrapper for npm packages) mounted at /opt/agents/bin/<BinaryName>.
	BinaryPath string
	// PackageDir is non-empty for npm package releases and holds the verified
	// extracted package tree mounted read-only at /opt/agents/pkg/<Kind>.
	PackageDir string
	// EntryRel is the relative entrypoint inside PackageDir for npm packages.
	EntryRel string
}

// Replaceable test hooks for hermetic unit tests.
var (
	ensurePinnedAgent  = defaultEnsurePinnedAgent
	cachedPinnedAgents = defaultCachedPinnedAgents
)

// EnsurePinnedAgent downloads (when missing), verifies by exact byte size,
// SHA-256 and optional SRI integrity into the host artefact store, and returns
// the read-only host path(s) for ag on linux/<arch>.
func EnsurePinnedAgent(ctx context.Context, ag agents.Agent, arch string) (PinnedAgent, error) {
	return ensurePinnedAgent(ctx, ag, arch)
}

// CachedPinnedAgents returns every pinned agent for linux/<arch> that is
// already verified in the host artefact store, without making network calls.
func CachedPinnedAgents(arch string) []PinnedAgent {
	return cachedPinnedAgents(arch)
}

// PinnedAgentSources returns read-only image.AgentSource entries built strictly
// from verified pinned releases in the host artefact store, never from ~/.local
// or host PATH. Each kind in ensureKinds is downloaded and verified if missing;
// all other already-cached pinned agents for arch are included too.
func PinnedAgentSources(ctx context.Context, arch string, ensureKinds ...string) ([]image.AgentSource, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	byKind := map[string]PinnedAgent{}
	var order []string
	add := func(pa PinnedAgent) {
		if _, exists := byKind[pa.Kind]; exists {
			return
		}
		byKind[pa.Kind] = pa
		order = append(order, pa.Kind)
	}
	for _, kind := range ensureKinds {
		kind = strings.TrimSpace(kind)
		if kind == "" || kind == "shell" {
			continue
		}
		ag, ok := agents.Find(kind)
		if !ok {
			return nil, UserError("agent_not_found", fmt.Sprintf("unknown agent %q", kind), "Choose an agent from agents ls.")
		}
		pa, err := EnsurePinnedAgent(ctx, ag, arch)
		if err != nil {
			return nil, err
		}
		add(pa)
	}
	for _, pa := range CachedPinnedAgents(arch) {
		add(pa)
	}
	sources := make([]image.AgentSource, 0, len(order))
	for _, kind := range order {
		pa := byKind[kind]
		sources = append(sources, image.AgentSource{
			Kind:       pa.Kind,
			BinaryName: pa.BinaryName,
			BinaryPath: pa.BinaryPath,
			PackageDir: pa.PackageDir,
			Pinned:     true,
		})
	}
	return sources, nil
}

func defaultEnsurePinnedAgent(ctx context.Context, ag agents.Agent, arch string) (PinnedAgent, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	if ag.Release == nil {
		return PinnedAgent{}, UserError(
			"agent_unpinned",
			ag.Title+" has no pinned release for walled sessions",
			pinnedAgentHint(),
		)
	}
	asset, ok := ag.Release.AssetFor("linux", arch)
	if !ok {
		return PinnedAgent{}, UserError(
			"agent_unsupported_arch",
			fmt.Sprintf("%s %s has no pinned release for linux/%s", ag.Title, ag.Release.Version, arch),
			"Run on linux/amd64 or linux/arm64, or run unwalled with --wall none --downgrade.",
		)
	}
	normHex, ok := api.NormalizeSHA256Hex(asset.SHA256)
	if !ok {
		return PinnedAgent{}, UserError("bad_pin", ag.Title+" has an invalid pinned SHA-256 digest", "Update the host helper.")
	}
	asset.SHA256 = normHex

	if err := ensureArtefactDirs(); err != nil {
		return PinnedAgent{}, err
	}
	unlock, err := lockArtefact(ctx, asset.SHA256)
	if err != nil {
		return PinnedAgent{}, err
	}
	defer unlock()

	mode := os.FileMode(0o444)
	if ag.Release.Format == agents.ReleaseBinary {
		mode = 0o555
	}
	artefactPath, err := fetchPinnedAgentArtefact(ctx, ag.Kind+" "+ag.Release.Version, asset, mode)
	if err != nil {
		return PinnedAgent{}, err
	}

	binName := ag.Release.BinaryName(firstBinary(ag))
	if binName == "" {
		return PinnedAgent{}, UserError("bad_pin", ag.Title+" has no pinned binary name", "Update the host helper.")
	}
	switch ag.Release.Format {
	case agents.ReleaseBinary:
		return PinnedAgent{
			Kind:       ag.Kind,
			Version:    ag.Release.Version,
			Format:     ag.Release.Format,
			BinaryName: binName,
			SHA256:     asset.SHA256,
			BinaryPath: artefactPath,
		}, nil
	case agents.ReleaseTarGz:
		return materializeTarGzAgent(ag.Kind, ag.Release.Version, binName, asset, artefactPath)
	case agents.ReleaseNPM:
		return materializeNPMAgent(ag.Kind, ag.Release.Version, binName, asset, artefactPath)
	default:
		return PinnedAgent{}, UserError("bad_pin", fmt.Sprintf("%s uses unsupported release format %q", ag.Title, ag.Release.Format), "Update the host helper.")
	}
}

func defaultCachedPinnedAgents(arch string) []PinnedAgent {
	if arch == "" {
		arch = runtime.GOARCH
	}
	var out []PinnedAgent
	for _, ag := range agents.All() {
		if ag.Release == nil {
			continue
		}
		asset, ok := ag.Release.AssetFor("linux", arch)
		if !ok {
			continue
		}
		normHex, ok := api.NormalizeSHA256Hex(asset.SHA256)
		if !ok {
			continue
		}
		asset.SHA256 = normHex
		if pa, ok := verifyCachedPinnedAgent(ag, asset); ok {
			out = append(out, pa)
		}
	}
	return out
}

func fetchPinnedAgentArtefact(ctx context.Context, label string, asset agents.ReleaseAsset, mode os.FileMode) (string, error) {
	if asset.Size <= 0 || asset.Size > maxRuntimeAssetBytes {
		return "", UserError("bad_pin", fmt.Sprintf("invalid pinned size %d for %s", asset.Size, label), "Update the host helper.")
	}
	u, err := url.Parse(strings.TrimSpace(asset.URL))
	if err != nil || u.Host == "" {
		return "", UserError("bad_pin", "invalid pinned download URL for "+label, "Update the host helper.")
	}
	if !allowInsecureRuntimeURL && !strings.EqualFold(u.Scheme, "https") {
		return "", UserError("bad_pin", fmt.Sprintf("pinned download URL for %s must use HTTPS", label), "Update the host helper.")
	}
	wantSRI, err := parseSHA512Integrity(asset.Integrity)
	if err != nil {
		return "", UserError("bad_pin", fmt.Sprintf("invalid pinned integrity for %s: %v", label, err), "Update the host helper.")
	}

	dst := paths.ArtefactFile(asset.SHA256)
	if verifyExistingArtefactWithSRI(dst, asset.SHA256, asset.Size, wantSRI) {
		_ = os.Chmod(dst, mode)
		return dst, nil
	}

	tr := registerTransfer(asset.SHA256, label, asset.Size)
	defer unregisterTransfer(tr)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return "", UserError("agent_fetch_failed", fmt.Sprintf("could not download %s: %v", label, err), "Check host network access and try again.")
	}
	hc := runtimeHTTPClient()
	resp, err := hc.Do(req)
	if err != nil {
		return "", UserError("agent_fetch_failed", fmt.Sprintf("could not download %s: %v", label, err), "Check host network access and try again.")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", UserError("agent_fetch_failed", fmt.Sprintf("could not download %s: HTTP %d", label, resp.StatusCode), "Check host network access or update the host helper.")
	}
	if resp.ContentLength > asset.Size {
		return "", UserError("runtime_too_big", fmt.Sprintf("%s is larger than its pinned size (%d > %d bytes)", label, resp.ContentLength, asset.Size), "Update the host helper or check the pinned release.")
	}

	partPath := filepath.Join(paths.ArtefactsIncomingDir(), asset.SHA256+"."+randomHex(8)+".part")
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("create incoming agent part file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	h256 := sha256.New()
	writers := []io.Writer{f, h256, progressWriter{t: tr}}
	var h512 hash.Hash
	if wantSRI != "" {
		h512 = sha512.New()
		writers = append(writers, h512)
	}
	n, copyErr := io.Copy(io.MultiWriter(writers...), io.LimitReader(resp.Body, asset.Size+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", UserError("agent_fetch_failed", fmt.Sprintf("download of %s stopped: %v", label, copyErr), "Check host network access and try again.")
	}
	if closeErr != nil {
		return "", fmt.Errorf("close incoming agent part file: %w", closeErr)
	}
	if n > asset.Size {
		return "", UserError("runtime_too_big", fmt.Sprintf("%s exceeded its pinned size of %d bytes", label, asset.Size), "Update the host helper or check the pinned release.")
	}
	if n != asset.Size {
		return "", UserError("digest_mismatch", fmt.Sprintf("%s download was cut short (%d of %d bytes)", label, n, asset.Size), "Retry the download.")
	}
	gotHex := hex.EncodeToString(h256.Sum(nil))
	if gotHex != asset.SHA256 {
		return "", UserError("digest_mismatch", fmt.Sprintf("%s does not match its pinned SHA-256 (got %s, want %s)", label, gotHex[:12], asset.SHA256[:12]), "Retry or update the host helper.")
	}
	if h512 != nil {
		gotSRI := "sha512-" + base64.StdEncoding.EncodeToString(h512.Sum(nil))
		if gotSRI != wantSRI {
			return "", UserError("digest_mismatch", label+" does not match its pinned SHA-512 integrity", "Retry or update the host helper.")
		}
	}

	if _, err := placeVerifiedArtefact(partPath, dst, asset.SHA256, asset.Size, mode, false); err != nil {
		return "", err
	}
	cleanup = false
	return dst, nil
}

func parseSHA512Integrity(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	b64, ok := strings.CutPrefix(raw, "sha512-")
	if !ok {
		return "", errors.New("integrity must start with sha512-")
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != sha512.Size {
		return "", errors.New("invalid sha512 base64 digest")
	}
	return "sha512-" + base64.StdEncoding.EncodeToString(decoded), nil
}

func verifyExistingArtefactWithSRI(path, wantHex string, wantSize int64, wantSRI string) bool {
	if wantSRI == "" {
		return verifyExistingArtefact(path, wantHex, wantSize)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	fi, err := root.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != wantSize {
		return false
	}
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	h256 := sha256.New()
	h512 := sha512.New()
	n, err := io.Copy(io.MultiWriter(h256, h512), io.LimitReader(f, wantSize+1))
	if err != nil || n != wantSize {
		return false
	}
	if hex.EncodeToString(h256.Sum(nil)) != wantHex {
		return false
	}
	return "sha512-"+base64.StdEncoding.EncodeToString(h512.Sum(nil)) == wantSRI
}

func lockArtefact(ctx context.Context, shaHex string) (func(), error) {
	lockPath := filepath.Join(paths.ArtefactsIncomingDir(), shaHex+".lock")
	deadline := time.Now().Add(pinnedAgentLockTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("lock artefact %s: %w", shaHex[:12], err)
		}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = f.Close()
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("lock artefact %s: %w", shaHex[:12], err)
		}
		if ctx.Err() != nil {
			return nil, UserError("agent_fetch_failed", "timed out waiting for another agent download to finish", "Wait a moment and try again.")
		}
		if !time.Now().Before(deadline) {
			return nil, UserError("busy", "another session is still downloading this agent release", "Wait until it finishes and try again.")
		}
		select {
		case <-ctx.Done():
			return nil, UserError("agent_fetch_failed", "cancelled while waiting for agent download", "Try again.")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func firstBinary(ag agents.Agent) string {
	for _, b := range ag.Binaries {
		if b != "" && !strings.HasPrefix(b, "$") {
			return b
		}
	}
	return ""
}

func pinnedAgentHint() string {
	var kinds []string
	for _, a := range agents.All() {
		if a.Release != nil {
			kinds = append(kinds, a.Kind)
		}
	}
	if len(kinds) == 0 {
		return "Run unwalled with --wall none --downgrade."
	}
	list := kinds[0]
	if len(kinds) > 1 {
		list = strings.Join(kinds[:len(kinds)-1], ", ") + " or " + kinds[len(kinds)-1]
	}
	return "Use a pinned agent (" + list + "), or run unwalled with --wall none --downgrade."
}
