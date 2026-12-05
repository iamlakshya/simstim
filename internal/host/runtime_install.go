package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
)

const (
	// maxRuntimeAssetBytes caps any single runtime artefact to guard against
	// corrupted or hostile manifests.
	maxRuntimeAssetBytes = 2 << 30 // 2 GiB
)

// runtimeHTTPClient performs runtime.fetch HTTPS downloads. Tests replace it.
var runtimeHTTPClient = func() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !allowInsecureRuntimeURL && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects while downloading runtime file")
			}
			return nil
		},
	}
}

// allowInsecureRuntimeURL lets unit tests serve runtime files over local HTTP.
var allowInsecureRuntimeURL bool

// SetRuntimeHTTPForTest swaps the HTTP client used by runtime.fetch and
// optionally allows plain HTTP URLs in tests, returning a restore function.
func SetRuntimeHTTPForTest(c *http.Client, allowHTTP bool) func() {
	oldClient := runtimeHTTPClient
	oldAllow := allowInsecureRuntimeURL
	if c != nil {
		runtimeHTTPClient = func() *http.Client { return c }
	}
	allowInsecureRuntimeURL = allowHTTP
	return func() {
		runtimeHTTPClient = oldClient
		allowInsecureRuntimeURL = oldAllow
	}
}

// RuntimeStatusReport returns the runtime labels installed on this host, the
// content-addressed files present in artefacts/sha256/, and any live
// runtime.fetch downloads in progress (isolation spec 14.9.3).
func RuntimeStatusReport() (api.RuntimeStatusResult, error) {
	return runtimeStatusReportWith(nil, false, nil)
}

// RuntimeStatusReportWith returns runtime status and, when verify is true,
// hashes stored artefacts (restricted to digests when non-empty) so files
// whose bytes no longer match their digest are omitted and repaired by
// host upgrade.
func RuntimeStatusReportWith(verify bool, digests []string) (api.RuntimeStatusResult, error) {
	return runtimeStatusReportWith(nil, verify, digests)
}

func runtimeStatusReportWith(tracker *runtimeTransferTracker, verify bool, digests []string) (api.RuntimeStatusResult, error) {
	labels, err := readStoredRuntimeLabels()
	if err != nil {
		return api.RuntimeStatusResult{}, err
	}
	runtimes := make([]string, 0, len(labels))
	for _, l := range labels {
		runtimes = append(runtimes, l.Runtime)
	}
	checkSet := normalizeDigestCheckSet(verify, digests)
	files, err := scanStoredRuntimeFiles(verify, checkSet)
	if err != nil {
		return api.RuntimeStatusResult{}, err
	}
	if verify {
		dropUnextractedGVisor(files, checkSet)
	}
	return api.RuntimeStatusResult{
		Runtimes:    runtimes,
		Files:       files,
		Active:      tracker.snapshot(),
		ArtefactDir: paths.ArtefactsSHA256Dir(),
	}, nil
}

func normalizeDigestCheckSet(verify bool, digests []string) map[string]bool {
	if !verify || len(digests) == 0 {
		return nil
	}
	checkSet := make(map[string]bool, len(digests))
	for _, d := range digests {
		if norm, ok := api.NormalizeSHA256Hex(d); ok {
			checkSet[norm] = true
		}
	}
	return checkSet
}

func scanStoredRuntimeFiles(verify bool, checkSet map[string]bool) (map[string]int64, error) {
	files := map[string]int64{}
	entries, err := os.ReadDir(paths.ArtefactsSHA256Dir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return files, nil
		}
		return nil, fmt.Errorf("read stored runtime artefacts: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		hexDigest, ok := api.NormalizeSHA256Hex(e.Name())
		if !ok || hexDigest != e.Name() {
			continue
		}
		p := paths.ArtefactFile(hexDigest)
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("inspect stored runtime artefact %s: %w", hexDigest, err)
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if verify && (checkSet == nil || checkSet[hexDigest]) && !verifyExistingArtefact(p, hexDigest, fi.Size()) {
			continue
		}
		files[hexDigest] = fi.Size()
	}
	return files, nil
}

func dropUnextractedGVisor(files map[string]int64, checkSet map[string]bool) {
	gp, err := gvisor.PinForArch(runtime.GOARCH)
	if err != nil {
		return
	}
	if _, ok := files[gp.TarballSHA256]; !ok {
		return
	}
	if checkSet != nil && !checkSet[gp.TarballSHA256] {
		return
	}
	if _, rerr := gvisor.FindPinnedRunsc(runtime.GOARCH); rerr != nil {
		delete(files, gp.TarballSHA256)
	}
}

// FetchRuntime downloads each missing runtime asset from its HTTPS URL into a
// unique part file under artefacts/incoming/, enforces the exact size ceiling,
// verifies its SHA-256, and moves it atomically into artefacts/sha256/<hex>
// with mode 0444 (or 0555 for VMM and runsc) (isolation spec 14.5 and 14.9.3).
func FetchRuntime(ctx context.Context, args api.RuntimeFetchArgs) (api.RuntimeInstallResult, error) {
	return fetchRuntimeWith(ctx, runtimeTransfersFromContext(ctx), args)
}

func fetchRuntimeWith(ctx context.Context, tracker *runtimeTransferTracker, args api.RuntimeFetchArgs) (api.RuntimeInstallResult, error) {
	if args.Runtime != "" && !api.ValidRuntimeLabel(args.Runtime) {
		return api.RuntimeInstallResult{}, UserError("bad_request", fmt.Sprintf("invalid runtime label %q", args.Runtime), "Update the client.")
	}
	if err := ensureArtefactDirs(); err != nil {
		return api.RuntimeInstallResult{}, err
	}
	unlockStore, err := lockRuntimeStore(ctx, false)
	if err != nil {
		return api.RuntimeInstallResult{}, err
	}
	defer unlockStore()

	res := api.RuntimeInstallResult{
		Runtime:   args.Runtime,
		Installed: make([]api.RuntimeInstalledFile, 0, len(args.Items)),
	}
	assets := make([]api.RuntimeAsset, 0, len(args.Items))
	hc := runtimeHTTPClient()
	for _, raw := range args.Items {
		item, err := validateRuntimeAsset(raw, true)
		if err != nil {
			return api.RuntimeInstallResult{}, err
		}
		rec, err := fetchOneRuntimeAsset(ctx, tracker, hc, item)
		if err != nil {
			return api.RuntimeInstallResult{}, err
		}
		res.Installed = append(res.Installed, rec)
		assets = append(assets, item)
	}
	if args.Runtime != "" {
		if err := recordRuntimeLabelCtx(ctx, args.Runtime, args.Release, assets, args.LabelItems); err != nil {
			return api.RuntimeInstallResult{}, err
		}
	}
	return res, nil
}

// InstallRuntime verifies part files uploaded by the laptop into
// artefacts/incoming/ against their expected size and SHA-256 and installs each
// atomically into artefacts/sha256/<hex> (isolation spec 14.5 and 14.9.3).
func InstallRuntime(ctx context.Context, args api.RuntimeInstallArgs) (api.RuntimeInstallResult, error) {
	if args.Runtime != "" && !api.ValidRuntimeLabel(args.Runtime) {
		return api.RuntimeInstallResult{}, UserError("bad_request", fmt.Sprintf("invalid runtime label %q", args.Runtime), "Update the client.")
	}
	if err := ensureArtefactDirs(); err != nil {
		return api.RuntimeInstallResult{}, err
	}
	unlockStore, err := lockRuntimeStore(ctx, false)
	if err != nil {
		return api.RuntimeInstallResult{}, err
	}
	defer unlockStore()

	res := api.RuntimeInstallResult{
		Runtime:   args.Runtime,
		Installed: make([]api.RuntimeInstalledFile, 0, len(args.Items)),
	}
	assets := make([]api.RuntimeAsset, 0, len(args.Items))
	for _, entry := range args.Items {
		item, err := validateRuntimeAsset(entry.Asset, false)
		if err != nil {
			return api.RuntimeInstallResult{}, err
		}
		rec, err := installOneRuntimePart(ctx, item, entry.Part)
		if err != nil {
			return api.RuntimeInstallResult{}, err
		}
		res.Installed = append(res.Installed, rec)
		assets = append(assets, item)
	}
	if args.Runtime != "" {
		if err := recordRuntimeLabelCtx(ctx, args.Runtime, args.Release, assets, args.LabelItems); err != nil {
			return api.RuntimeInstallResult{}, err
		}
	}
	return res, nil
}

func fetchOneRuntimeAsset(ctx context.Context, tracker *runtimeTransferTracker, hc *http.Client, item api.RuntimeAsset) (api.RuntimeInstalledFile, error) {
	dst := paths.ArtefactFile(item.SHA256)
	mode := runtimeFileMode(item)
	wantVerity := shouldEnableFSVerity(item)
	if verifyExistingArtefact(dst, item.SHA256, item.Size) {
		fsvOn, err := finalizeRuntimeFile(dst, mode, wantVerity)
		if err != nil {
			return api.RuntimeInstalledFile{}, err
		}
		if err := ensureGVisorFromArtefact(ctx, dst, item); err != nil {
			return api.RuntimeInstalledFile{}, err
		}
		return api.RuntimeInstalledFile{
			Kind:            item.Kind,
			Name:            item.Name,
			SHA256:          item.SHA256,
			Size:            item.Size,
			Path:            dst,
			AlreadyPresent:  true,
			FSVerityEnabled: fsvOn,
		}, nil
	}

	start := time.Now()
	wantSize := item.Size
	wantSHA := item.SHA256
	if item.IsMemberArchive() {
		wantSize = item.ArchiveSize
		wantSHA = item.ArchiveSHA256
	}
	dlPath, err := downloadRuntimeToIncoming(ctx, tracker, hc, item.Name, item.URL, wantSHA, wantSize)
	if err != nil {
		return api.RuntimeInstalledFile{}, err
	}
	partPath := dlPath
	if item.IsMemberArchive() {
		defer func() { _ = os.Remove(dlPath) }()
		extracted := filepath.Join(paths.ArtefactsIncomingDir(), item.SHA256+"."+randomHex()+".part")
		if err := supply.ExtractVerifiedTarMember(ctx, dlPath, item.ArchiveFormat, item.ArchiveMember, extracted, item.Size, item.SHA256); err != nil {
			_ = os.Remove(extracted)
			return api.RuntimeInstalledFile{}, UserError("digest_mismatch", fmt.Sprintf("could not extract %s: %v", item.Name, err), "Retry with --images laptop, or run `"+brand.Name+" host upgrade`.")
		}
		partPath = extracted
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	fsvOn, err := placeVerifiedArtefact(partPath, dst, item.SHA256, item.Size, mode, wantVerity)
	if err != nil {
		return api.RuntimeInstalledFile{}, err
	}
	cleanup = false
	if err := ensureGVisorFromArtefact(ctx, dst, item); err != nil {
		return api.RuntimeInstalledFile{}, err
	}
	return api.RuntimeInstalledFile{
		Kind:            item.Kind,
		Name:            item.Name,
		SHA256:          item.SHA256,
		Size:            item.Size,
		Path:            dst,
		DurationMS:      time.Since(start).Milliseconds(),
		FSVerityEnabled: fsvOn,
	}, nil
}

func downloadRuntimeToIncoming(ctx context.Context, tracker *runtimeTransferTracker, hc *http.Client, name, rawURL, wantSHA string, wantSize int64) (string, error) {
	tr := tracker.register(wantSHA, name, wantSize)
	defer tracker.unregister(tr)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", UserError("runtime_fetch_failed", fmt.Sprintf("could not download %s: %v", name, err), "Check the release URL or retry with --images laptop.")
	}
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", UserError("runtime_fetch_failed", fmt.Sprintf("could not download %s: %v", name, err), "Check host network access or retry with --images laptop.")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", UserError("runtime_fetch_failed", fmt.Sprintf("could not download %s: HTTP %d", name, resp.StatusCode), "Check host network access or retry with --images laptop.")
	}
	if resp.ContentLength > wantSize {
		return "", UserError("runtime_too_big", fmt.Sprintf("%s is larger than its manifest size (%d > %d bytes)", name, resp.ContentLength, wantSize), "Retry with --images laptop or check the release manifest.")
	}

	partPath := filepath.Join(paths.ArtefactsIncomingDir(), wantSHA+"."+randomHex()+".part")
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("create incoming part file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h, progressWriter{t: tr}), io.LimitReader(resp.Body, wantSize+1))
	closeErr := f.Close()
	if copyErr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", UserError("runtime_fetch_failed", fmt.Sprintf("download of %s stopped: %v", name, copyErr), "Retry or pass --images laptop.")
	}
	if closeErr != nil {
		return "", fmt.Errorf("close part file: %w", closeErr)
	}
	if n > wantSize {
		return "", UserError("runtime_too_big", fmt.Sprintf("%s exceeded its manifest size of %d bytes", name, wantSize), "Retry with --images laptop or check the release manifest.")
	}
	if n != wantSize {
		return "", UserError("digest_mismatch", fmt.Sprintf("%s download was cut short (%d of %d bytes)", name, n, wantSize), "Retry the download or pass --images laptop.")
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if gotHex != wantSHA {
		return "", UserError("digest_mismatch", fmt.Sprintf("%s does not match its manifest SHA-256 (got %s, want %s)", name, gotHex[:12], wantSHA[:12]), "Retry with --images laptop, or run `"+brand.Name+" host upgrade`.")
	}
	cleanup = false
	return partPath, nil
}

func ensureGVisorFromArtefact(ctx context.Context, dst string, item api.RuntimeAsset) error {
	if item.Kind != "gvisor" || !item.IsBundleArchive() {
		return nil
	}
	arch := item.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != runtime.GOARCH {
		return nil
	}
	return gvisor.InstallFromArtefact(ctx, dst, arch)
}

func installOneRuntimePart(ctx context.Context, item api.RuntimeAsset, partName string) (api.RuntimeInstalledFile, error) {
	if partName == "" || filepath.Base(partName) != partName || !strings.HasSuffix(partName, ".part") ||
		strings.ContainsAny(partName, `/\`) || partName == "." || partName == ".." {
		return api.RuntimeInstalledFile{}, UserError("bad_request", fmt.Sprintf("invalid incoming part name %q", partName), "Update the client.")
	}

	incomingDir := paths.ArtefactsIncomingDir()
	start := time.Now()
	root, err := os.OpenRoot(incomingDir)
	if err != nil {
		return api.RuntimeInstalledFile{}, fmt.Errorf("open incoming directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(partName)
		}
	}()

	fi, err := root.Lstat(partName)
	if err != nil {
		return api.RuntimeInstalledFile{}, UserError("runtime_missing", fmt.Sprintf("uploaded runtime part %s was not found", partName), "Retry the transfer.")
	}
	if !fi.Mode().IsRegular() {
		return api.RuntimeInstalledFile{}, UserError("bad_request", fmt.Sprintf("uploaded runtime part %s is not a regular file", partName), "Retry the transfer.")
	}
	if fi.Size() > item.Size {
		return api.RuntimeInstalledFile{}, UserError("runtime_too_big", fmt.Sprintf("%s is larger than its manifest size (%d > %d bytes)", item.Name, fi.Size(), item.Size), "Retry the transfer.")
	}

	f, err := root.Open(partName)
	if err != nil {
		return api.RuntimeInstalledFile{}, fmt.Errorf("open uploaded part %s: %w", partName, err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(f, item.Size+1))
	_ = f.Close()
	if copyErr != nil {
		return api.RuntimeInstalledFile{}, fmt.Errorf("hash uploaded part %s: %w", partName, copyErr)
	}
	if n > item.Size {
		return api.RuntimeInstalledFile{}, UserError("runtime_too_big", fmt.Sprintf("%s exceeded its manifest size of %d bytes", item.Name, item.Size), "Retry the transfer.")
	}
	if n != item.Size {
		return api.RuntimeInstalledFile{}, UserError("digest_mismatch", fmt.Sprintf("%s upload was incomplete (%d of %d bytes)", item.Name, n, item.Size), "Retry the transfer.")
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if gotHex != item.SHA256 {
		return api.RuntimeInstalledFile{}, UserError("digest_mismatch", fmt.Sprintf("%s does not match its manifest SHA-256 (got %s, want %s)", item.Name, gotHex[:12], item.SHA256[:12]), "Retry the transfer.")
	}

	partPath := filepath.Join(incomingDir, partName)
	dst := paths.ArtefactFile(item.SHA256)
	fsvOn, err := placeVerifiedArtefact(partPath, dst, item.SHA256, item.Size, runtimeFileMode(item), shouldEnableFSVerity(item))
	if err != nil {
		return api.RuntimeInstalledFile{}, err
	}
	cleanup = false
	if err := ensureGVisorFromArtefact(ctx, dst, item); err != nil {
		return api.RuntimeInstalledFile{}, err
	}
	return api.RuntimeInstalledFile{
		Kind:            item.Kind,
		Name:            item.Name,
		SHA256:          item.SHA256,
		Size:            item.Size,
		Path:            dst,
		DurationMS:      time.Since(start).Milliseconds(),
		FSVerityEnabled: fsvOn,
	}, nil
}
