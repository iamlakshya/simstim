package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/release"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	defaultGitHubAPIBase   = "https://api.github.com"
	maxReleaseAPIBytes     = 2 << 20
	maxReleaseChecksumSize = 4 << 20
	maxReleaseSigSize      = 1 << 20
	maxReleaseArchiveBytes = 256 << 20
	maxReleaseBinaryBytes  = 512 << 20

	// UpgradeActionUpgraded reports that the client binary was replaced.
	UpgradeActionUpgraded = "upgraded"
	// UpgradeActionAvailable reports that a newer release is available (--dry-run).
	UpgradeActionAvailable = "upgrade_available"
	// UpgradeActionUpToDate reports that this client already matches the target release.
	UpgradeActionUpToDate = "up_to_date"
	// UpgradeActionManagedExternally reports that a package manager owns the binary.
	UpgradeActionManagedExternally = "managed_externally"
)

// UpgradeOptions configures a user-initiated client upgrade. Callers pass
// environment values and paths explicitly so core upgrade logic neither reads
// the process environment nor contacts the network on its own.
type UpgradeOptions struct {
	CurrentVersion string
	TargetVersion  string
	ReleasesURL    string
	APIBaseURL     string
	DownloadBase   string
	Repo           string
	GitHubToken    string
	Signers        string
	GOOS           string
	GOARCH         string
	ExecPath       string
	HTTPClient     *http.Client
}

// UpgradePlan describes the resolved client release target before any binary
// download or replacement runs.
type UpgradePlan struct {
	CurrentVersion string
	TargetVersion  string
	TargetTag      string
	ArchiveName    string
	BaseURL        string
	BinaryPath     string
	ManagedBy      string
	Action         string
	ExplicitTarget bool
}

// BinaryVersionInfo holds the subset of `version --json` needed to identify
// an upgraded client binary's embedded helper version.
type BinaryVersionInfo struct {
	Version  string `json:"version"`
	Protocol string `json:"protocol"`
	Helper   string `json:"helper"`
}

// ResolveUpgradePlan checks platform support, resolves the target release tag
// (fetching GitHub's latest release only when TargetVersion is empty), detects
// whether a package manager owns the current binary, and computes the planned
// action without downloading the release archive or modifying disk.
func ResolveUpgradePlan(ctx context.Context, opts UpgradeOptions) (UpgradePlan, error) {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if err := checkUpgradePlatform(goos, goarch); err != nil {
		return UpgradePlan{}, err
	}

	curVer := strings.TrimPrefix(strings.TrimSpace(opts.CurrentVersion), "v")
	if curVer == "" {
		curVer = strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
	}

	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = defaultReleaseRepo()
	}

	tag, ver, explicit, err := resolveTargetRelease(ctx, opts, repo)
	if err != nil {
		return UpgradePlan{}, err
	}

	rawPath, resolvedPath, err := resolveClientBinaryPath(opts.ExecPath)
	if err != nil {
		return UpgradePlan{}, err
	}
	managedBy := DetectInstallManager(rawPath, resolvedPath)

	baseURL := strings.TrimSuffix(strings.TrimSpace(opts.ReleasesURL), "/")
	if baseURL == "" {
		dlBase := strings.TrimSuffix(strings.TrimSpace(opts.DownloadBase), "/")
		if dlBase == "" {
			if repo == "" {
				return UpgradePlan{}, &UserError{
					Msg:  "cannot determine the release repository for this build",
					Hint: fmt.Sprintf("Set %s to a release mirror and pass --to vX.Y.Z.", brand.Env("RELEASES_URL")),
					Code: "no_release_repo",
				}
			}
			dlBase = "https://github.com/" + repo + "/releases/download"
		}
		baseURL = dlBase + "/" + tag
	}

	action := plannedUpgradeAction(curVer, ver, explicit, managedBy)
	return UpgradePlan{
		CurrentVersion: curVer,
		TargetVersion:  ver,
		TargetTag:      tag,
		ArchiveName:    fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, goos, goarch),
		BaseURL:        baseURL,
		BinaryPath:     resolvedPath,
		ManagedBy:      managedBy,
		Action:         action,
		ExplicitTarget: explicit,
	}, nil
}

func checkUpgradePlatform(goos, goarch string) error {
	if (goos != "darwin" && goos != "linux") || (goarch != "amd64" && goarch != "arm64") {
		return &UserError{
			Msg:  fmt.Sprintf("upgrade supports macOS and Linux on amd64 and arm64, not %s/%s", goos, goarch),
			Hint: "Download a release archive manually or build from source with `go install`.",
			Code: "unsupported_platform",
		}
	}
	return nil
}

func defaultReleaseRepo() string {
	mod := strings.TrimSpace(version.Module())
	if repo, ok := strings.CutPrefix(mod, "github.com/"); ok {
		parts := strings.Split(repo, "/")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return parts[0] + "/" + parts[1]
		}
	}
	return ""
}

func resolveTargetRelease(ctx context.Context, opts UpgradeOptions, repo string) (tag, ver string, explicit bool, err error) {
	if raw := strings.TrimSpace(opts.TargetVersion); raw != "" {
		tag, ver, err = NormalizeReleaseTag(raw)
		if err != nil {
			return "", "", true, err
		}
		return tag, ver, true, nil
	}
	if strings.TrimSpace(opts.ReleasesURL) != "" {
		return "", "", false, &UserError{
			Msg:  fmt.Sprintf("set --to <version> when %s is set", brand.Env("RELEASES_URL")),
			Hint: brand.Name + " upgrade --to v0.1.0",
			Code: "version_required",
			Kind: KindUsage,
		}
	}
	if repo == "" {
		return "", "", false, &UserError{
			Msg:  "cannot determine the release repository for this build",
			Hint: fmt.Sprintf("Set %s to a release mirror and pass --to vX.Y.Z.", brand.Env("RELEASES_URL")),
			Code: "no_release_repo",
		}
	}
	latestTag, err := fetchLatestReleaseTag(ctx, opts, repo)
	if err != nil {
		return "", "", false, err
	}
	tag, ver, err = NormalizeReleaseTag(latestTag)
	if err != nil {
		return "", "", false, &UserError{
			Msg:  fmt.Sprintf("the latest release tag %q is not a valid version", latestTag),
			Hint: "Pass an explicit release tag with --to vX.Y.Z.",
			Code: "bad_release_tag",
		}
	}
	return tag, ver, false, nil
}

func plannedUpgradeAction(curVer, targetVer string, explicit bool, managedBy string) string {
	if managedBy != "" {
		return UpgradeActionManagedExternally
	}
	if curVer == targetVer {
		return UpgradeActionUpToDate
	}
	if !explicit {
		if cmp, ok := CompareSemver(curVer, targetVer); ok && cmp >= 0 {
			return UpgradeActionUpToDate
		}
	}
	return UpgradeActionAvailable
}

func resolveClientBinaryPath(explicit string) (rawPath, resolvedPath string, err error) {
	rawPath = strings.TrimSpace(explicit)
	if rawPath == "" {
		rawPath, err = os.Executable()
		if err != nil {
			return "", "", &UserError{
				Msg:  fmt.Sprintf("cannot locate the running %s binary: %v", brand.Name, err),
				Hint: "Reinstall with the installer script instead.",
				Code: "exec_path_failed",
			}
		}
	}
	resolvedPath = rawPath
	if eval, evalErr := filepath.EvalSymlinks(rawPath); evalErr == nil && eval != "" {
		resolvedPath = eval
	}
	return rawPath, resolvedPath, nil
}

// DetectInstallManager reports whether the client binary appears to be owned by
// an external package manager (currently "homebrew"), or "" for a direct binary.
func DetectInstallManager(execPath, resolvedPath string) string {
	for _, p := range []string{execPath, resolvedPath} {
		norm := strings.ToLower(filepath.ToSlash(p))
		if strings.Contains(norm, "/caskroom/") ||
			strings.Contains(norm, "/cellar/") ||
			strings.Contains(norm, "/opt/homebrew/bin/") ||
			strings.Contains(norm, "/.linuxbrew/bin/") {
			return "homebrew"
		}
	}
	return ""
}

// DownloadAndVerifyRelease downloads checksums.txt, checksums.txt.sig and the
// platform archive for plan, verifies the SSH signature and archive SHA-256
// before extracting anything, and returns the verified client binary bytes.
func DownloadAndVerifyRelease(ctx context.Context, opts UpgradeOptions, plan UpgradePlan) ([]byte, error) {
	hc := upgradeHTTPClient(opts.HTTPClient)
	allowLoopback := strings.TrimSpace(opts.ReleasesURL) == "" && strings.TrimSpace(opts.DownloadBase) != ""
	get := func(name string, limit int64) ([]byte, error) {
		rawURL := plan.BaseURL + "/" + name
		tok := ""
		if shouldAttachGitHubToken(rawURL, allowLoopback) {
			tok = opts.GitHubToken
		}
		return upgradeHTTPGet(ctx, hc, rawURL, tok, limit, "")
	}

	sums, err := get("checksums.txt", maxReleaseChecksumSize)
	if err != nil {
		if ctx.Err() != nil {
			return nil, stoppedBefore("download checksums.txt", ctx.Err())
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not download checksums.txt for %s: %v", plan.TargetTag, err),
			Hint: "Check your network and that the release tag exists.",
			Code: "download_failed",
		}
	}
	sig, err := get("checksums.txt.sig", maxReleaseSigSize)
	if err != nil {
		if ctx.Err() != nil {
			return nil, stoppedBefore("download checksums.txt.sig", ctx.Err())
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not download checksums.txt.sig for %s: %v", plan.TargetTag, err),
			Hint: "Releases must carry a signed checksums.txt.sig file; check your network or release tag.",
			Code: "download_failed",
		}
	}
	if err := release.VerifyChecksums(ctx, sums, sig, opts.Signers); err != nil {
		if ctx.Err() != nil {
			return nil, stoppedBefore("verify release signature", ctx.Err())
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("release verification failed for %s: %v", plan.TargetTag, err),
			Hint: "Nothing was installed. Check that you are downloading from an official release and try again.",
			Code: "signature_invalid",
			Kind: KindRefused,
		}
	}

	wantSHA := release.ChecksumOf(sums, plan.ArchiveName)
	if wantSHA == "" {
		return nil, &UserError{
			Msg:  fmt.Sprintf("checksums.txt for %s has no entry for %s", plan.TargetTag, plan.ArchiveName),
			Hint: "Nothing was installed. Verify that this release publishes binaries for your OS and architecture.",
			Code: "checksum_missing",
			Kind: KindRefused,
		}
	}

	archive, err := get(plan.ArchiveName, maxReleaseArchiveBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, stoppedBefore("download "+plan.ArchiveName, ctx.Err())
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not download %s: %v", plan.ArchiveName, err),
			Hint: "Check your network and try again.",
			Code: "download_failed",
		}
	}

	gotSum := sha256.Sum256(archive)
	if hex.EncodeToString(gotSum[:]) != wantSHA {
		return nil, &UserError{
			Msg:  fmt.Sprintf("checksum mismatch for %s, so nothing was installed", plan.ArchiveName),
			Hint: "Try again later or check the release by hand (see docs/contributing/releasing.md).",
			Code: "checksum_mismatch",
			Kind: KindRefused,
		}
	}

	bin, err := extractClientBinary(archive, brand.Name)
	if err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not extract %s from %s: %v", brand.Name, plan.ArchiveName, err),
			Hint: "Nothing was installed. Try downloading the release archive by hand.",
			Code: "archive_invalid",
		}
	}
	return bin, nil
}

// InstallBinaryAtomic replaces targetPath atomically by writing a new temporary
// executable in the same directory and renaming it into place.
func InstallBinaryAtomic(targetPath string, data []byte) error {
	if len(data) == 0 {
		return &UserError{
			Msg:  "refusing to install an empty binary",
			Hint: "Try running the upgrade again.",
			Code: "empty_binary",
		}
	}
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, "."+brand.Name+"-upgrade-*")
	if err != nil {
		return installWriteError(targetPath, dir, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return installWriteError(targetPath, dir, err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return installWriteError(targetPath, dir, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return installWriteError(targetPath, dir, err)
	}
	if err := tmp.Close(); err != nil {
		return installWriteError(targetPath, dir, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return installWriteError(targetPath, dir, err)
	}
	renamed = true
	return nil
}

func installWriteError(targetPath, dir string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot replace %s: permission denied", targetPath),
			Hint: fmt.Sprintf("Check write permissions on %s, or reinstall into ~/.local/bin.", dir),
			Code: "permission_denied",
		}
	}
	return &UserError{
		Msg:  fmt.Sprintf("cannot replace %s: %v", targetPath, err),
		Hint: fmt.Sprintf("Check disk space and permissions on %s.", dir),
		Code: "install_failed",
	}
}

const maxProbeBinaryOutput = 64 << 10

// ProbeBinaryVersion runs `<binPath> version --json` to read the version and
// embedded helper version of an upgraded binary on disk.
func ProbeBinaryVersion(ctx context.Context, binPath string) (BinaryVersionInfo, error) {
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, binPath, "version", "--json")
	cmd.WaitDelay = sshWaitDelay
	out, _, overflow, err := runBoundedCmdOutput(tctx, cancel, cmd, maxProbeBinaryOutput)
	if ctx.Err() != nil {
		return BinaryVersionInfo{}, ctx.Err()
	}
	if overflow {
		return BinaryVersionInfo{}, fmt.Errorf("run %s version --json: output exceeded %s", binPath, formatCopySize(maxProbeBinaryOutput))
	}
	if err != nil {
		return BinaryVersionInfo{}, fmt.Errorf("run %s version --json: %w", binPath, err)
	}
	var info BinaryVersionInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return BinaryVersionInfo{}, fmt.Errorf("parse %s version --json: %w", binPath, err)
	}
	return info, nil
}

func fetchLatestReleaseTag(ctx context.Context, opts UpgradeOptions, repo string) (string, error) {
	apiBase := strings.TrimSuffix(strings.TrimSpace(opts.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPIBase
	}
	rawURL := apiBase + "/repos/" + repo + "/releases/latest"
	hc := upgradeHTTPClient(opts.HTTPClient)
	tok := ""
	if shouldAttachGitHubToken(rawURL, strings.TrimSpace(opts.APIBaseURL) != "") {
		tok = opts.GitHubToken
	}
	body, err := upgradeHTTPGet(ctx, hc, rawURL, tok, maxReleaseAPIBytes, "application/vnd.github+json")
	if err != nil {
		if ctx.Err() != nil {
			return "", stoppedBefore("check the latest release", ctx.Err())
		}
		return "", &UserError{
			Msg:  fmt.Sprintf("could not check the latest release: %v", err),
			Hint: "Check your network, pass --to vX.Y.Z, or set GITHUB_TOKEN if you hit GitHub's rate limit.",
			Code: "release_check_failed",
		}
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || strings.TrimSpace(payload.TagName) == "" {
		return "", &UserError{
			Msg:  "could not read the latest release tag from GitHub",
			Hint: "Pass --to vX.Y.Z to install a specific release, or try again later.",
			Code: "release_check_failed",
		}
	}
	return strings.TrimSpace(payload.TagName), nil
}
