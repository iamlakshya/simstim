package image

import (
	"archive/tar"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// MaxSkippedReport caps how many omitted paths are returned to the client
	// while the filter still drops every matching entry.
	MaxSkippedReport = 500
)

// SaveStageConfig configures staging a saved microvm image from a guest tar
// stream under images/incoming/<saveID>/ (isolation spec 21.3 steps 4-7).
type SaveStageConfig struct {
	Ref            string            `json:"ref"`
	Arch           string            `json:"arch,omitempty"`
	Changes        []string          `json:"changes,omitempty"`
	GuestHome      string            `json:"guest_home,omitempty"`
	WorkspaceGuest string            `json:"workspace_guest,omitempty"`
	StateDirs      []string          `json:"state_dirs,omitempty"`
	CacheDirs      []string          `json:"cache_dirs,omitempty"`
	PathDirs       []string          `json:"path_dirs,omitempty"`
	DecoyPaths     []string          `json:"decoy_paths,omitempty"`
	Secrets        map[string]string `json:"secrets,omitempty"`
	Sentinels      map[string]string `json:"sentinels,omitempty"`
	Decoys         map[string]string `json:"decoys,omitempty"`
	Limits         Limits            `json:"limits,omitempty"`
	MemoryLimit    int64             `json:"memory_limit,omitempty"`
	SkipRootfs     bool              `json:"skip_rootfs,omitempty"`
}

// ClearSensitive wipes secret, sentinel and decoy maps in memory.
func (c *SaveStageConfig) ClearSensitive() {
	if c == nil {
		return
	}
	clear(c.Secrets)
	clear(c.Sentinels)
	clear(c.Decoys)
}

// SaveMeta is persisted inside images/incoming/<saveID>/save.json until
// image.keep promotes the staged image into the store or image.drop deletes it.
type SaveMeta struct {
	SaveID        string                 `json:"save_id"`
	Ref           string                 `json:"ref"`
	Digest        string                 `json:"digest"`
	Arch          string                 `json:"arch"`
	RootHash      string                 `json:"root_hash"`
	DataBlocks    uint64                 `json:"data_blocks"`
	Size          int64                  `json:"size"`
	Flagged       []api.ImageSaveFlagged `json:"flagged,omitempty"`
	Skipped       []api.ImageSaveSkipped `json:"skipped,omitempty"`
	SkippedTotal  int                    `json:"skipped_total,omitempty"`
	TarSHA256     string                 `json:"tar_sha256,omitempty"`
	RootfsEntries int64                  `json:"rootfs_entries,omitempty"`
	RootfsBytes   int64                  `json:"rootfs_bytes,omitempty"`
	HasRootfs     bool                   `json:"has_rootfs,omitempty"`
	StagedAt      time.Time              `json:"staged_at"`
}

// NewSaveID returns a random 32-hex staged save identifier.
func NewSaveID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isValidSaveID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// IncomingDir returns images/incoming/<saveID> after validating saveID.
func (s *Store) IncomingDir(saveID string) (string, error) {
	if !isValidSaveID(saveID) {
		return "", &Error{
			Code:    "bad_request",
			Message: fmt.Sprintf("invalid save id %q", saveID),
			Hint:    "Run `" + brand.Name + " image save` again.",
		}
	}
	return filepath.Join(s.Dir, "incoming", saveID), nil
}

// StageSaveFromTar filters, scans, reviews and converts a guest root tar stream
// into stageDir (rootfs.img, optional rootfs/ tree and save.json). Callers
// staging into Store.IncomingDir(saveID) must hold Store.LockIncoming(saveID)
// outside any converter jail so pruneIncoming cannot delete stageDir while
// conversion runs. On any error stageDir is deleted completely so nothing is
// kept (spec 21.3 step 5).
func StageSaveFromTar(r io.Reader, stageDir, saveID string, cfg SaveStageConfig) (SaveMeta, error) {
	defer cfg.ClearSensitive()
	if err := ValidateSaveRef(cfg.Ref); err != nil {
		return SaveMeta{}, err
	}
	if cfg.Arch == "" {
		cfg.Arch = runtime.GOARCH
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return SaveMeta{}, fmt.Errorf("create save staging dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = RemoveTree(stageDir)
		}
	}()

	imgPath := filepath.Join(stageDir, "rootfs.img")
	rfDir := ""
	if !cfg.SkipRootfs {
		rfDir = filepath.Join(stageDir, "rootfs")
	}

	out, err := convertSaveTar(r, imgPath, rfDir, cfg)
	if err != nil {
		return SaveMeta{}, err
	}

	flagged, err := MatchReviewChanges(cfg.Changes, out.setuidPaths, cfg.GuestHome, cfg.PathDirs)
	if err != nil {
		return SaveMeta{}, err
	}

	meta := SaveMeta{
		SaveID:        saveID,
		Ref:           cfg.Ref,
		Digest:        "sha256:" + out.imgSHA256,
		Arch:          cfg.Arch,
		RootHash:      out.rootHash,
		DataBlocks:    out.dataBlocks,
		Size:          out.size,
		Flagged:       flagged,
		Skipped:       out.skipped,
		SkippedTotal:  out.skippedTotal,
		TarSHA256:     out.rfRec.TarSHA256,
		RootfsEntries: out.rfRec.Entries,
		RootfsBytes:   out.rfRec.Bytes,
		HasRootfs:     rfDir != "",
		StagedAt:      time.Now().UTC(),
	}
	if err := writeJSONAtomic(filepath.Join(stageDir, "save.json"), meta); err != nil {
		return SaveMeta{}, err
	}
	cleanup = false
	return meta, nil
}

type saveConvertOut struct {
	imgSHA256    string
	rootHash     string
	dataBlocks   uint64
	size         int64
	rfRec        RootfsRecord
	setuidPaths  map[string]bool
	skipped      []api.ImageSaveSkipped
	skippedTotal int
}

func convertSaveTar(r io.Reader, imgPath, rfDir string, cfg SaveStageConfig) (saveConvertOut, error) {
	lim := cfg.Limits.withDefaults()
	imgFile, err := os.OpenFile(imgPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return saveConvertOut{}, fmt.Errorf("create staged rootfs.img: %w", err)
	}
	defer imgFile.Close()

	var (
		setuid       map[string]bool
		skipped      []api.ImageSaveSkipped
		skippedTotal int
	)
	pipeRes := runTarToExt4AndRootfs(cfg.Ref, imgFile, rfDir, lim, true, func(w io.Writer) error {
		var ferr error
		setuid, skipped, skippedTotal, ferr = filterAndScanSaveTar(r, w, cfg, lim)
		return ferr
	})
	if err := pickPipeConvertError(cfg.Ref, pipeRes); err != nil {
		return saveConvertOut{}, err
	}

	rootHash, dataBlocks, size, err := InspectExt4Verity(imgFile)
	if err != nil {
		return saveConvertOut{}, fmt.Errorf("inspect staged ext4 image: %w", err)
	}
	imgSHA, err := hashFileSHA256(imgFile)
	if err != nil {
		return saveConvertOut{}, err
	}
	if err := imgFile.Sync(); err != nil {
		return saveConvertOut{}, fmt.Errorf("sync staged rootfs.img: %w", err)
	}
	dropFileCache(imgFile)
	if err := imgFile.Chmod(0o444); err != nil {
		return saveConvertOut{}, fmt.Errorf("chmod staged rootfs.img: %w", err)
	}

	return saveConvertOut{
		imgSHA256:    imgSHA,
		rootHash:     rootHash,
		dataBlocks:   dataBlocks,
		size:         size,
		rfRec:        pipeRes.rf,
		setuidPaths:  setuid,
		skipped:      skipped,
		skippedTotal: skippedTotal,
	}, nil
}

type saveTarFilter struct {
	ref            string
	lim            Limits
	ex             *SaveExcluder
	scanner        *SecretScanner
	tw             *tar.Writer
	inStats        FlattenStats
	stats          FlattenStats
	seenTargets    map[string]bool
	droppedTargets map[string]string
	skippedDirs    map[string]bool
	setuid         map[string]bool
	skipped        []api.ImageSaveSkipped
	skippedTotal   int
}

func (f *saveTarFilter) recordSkip(absPath, reason string, isDir bool) {
	f.skippedTotal++
	if hasSkippedAncestor(absPath, f.skippedDirs) {
		return
	}
	if isDir {
		f.skippedDirs[absPath] = true
	}
	if len(f.skipped) < MaxSkippedReport {
		f.skipped = append(f.skipped, api.ImageSaveSkipped{Path: absPath, Reason: reason})
	}
}

func (f *saveTarFilter) processEntry(hdr *tar.Header, tr *tar.Reader) error {
	// Account every incoming tar header (including device nodes and excluded
	// entries) against Limits before filtering so an untrusted guest cannot
	// bypass MaxEntries/MaxUncompressedBytes or grow filter maps without bound.
	if err := accountEntry(&f.inStats, f.lim, f.ref, hdr.Name, hdr.Size); err != nil {
		return err
	}
	cleanName, err := cleanEntryPath(hdr.Name, f.lim.MaxPathBytes, f.ref)
	if err != nil {
		return err
	}
	if cleanName == "." {
		if hdr.Typeflag != tar.TypeDir {
			return badLayer(f.ref, fmt.Sprintf("root entry %q is not a directory", hdr.Name), nil)
		}
		return nil
	}
	if hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock {
		f.stats.DroppedDevices++
		return nil
	}
	if dropped, err := f.checkExcluded(hdr, cleanName); err != nil || dropped {
		return err
	}
	return f.emitEntry(hdr, cleanName, tr)
}

func (f *saveTarFilter) checkExcluded(hdr *tar.Header, cleanName string) (bool, error) {
	absPath := "/" + cleanName
	if why, drop := f.ex.Match(absPath); drop {
		if hdr.Typeflag != tar.TypeDir {
			f.droppedTargets[cleanName] = why
		}
		f.recordSkip(absPath, why, hdr.Typeflag == tar.TypeDir)
		return true, nil
	}
	if hdr.Typeflag != tar.TypeLink {
		return false, nil
	}
	target, err := cleanEntryPath(hdr.Linkname, f.lim.MaxPathBytes, f.ref)
	if err != nil {
		return false, err
	}
	if why, wasDropped := f.droppedTargets[target]; wasDropped {
		f.droppedTargets[cleanName] = why
		f.recordSkip(absPath, why, false)
		return true, nil
	}
	return false, nil
}

func (f *saveTarFilter) emitEntry(hdr *tar.Header, cleanName string, tr *tar.Reader) error {
	outHdr, err := normaliseHeader(hdr, cleanName, f.lim.MaxPathBytes, f.ref, f.seenTargets)
	if err != nil {
		return err
	}
	if err := accountEntry(&f.stats, f.lim, f.ref, cleanName, outHdr.Size); err != nil {
		return err
	}
	absPath := "/" + cleanName
	if err := f.scanHeaderMetadata(absPath, outHdr); err != nil {
		return err
	}
	if outHdr.Mode&(0o4000|0o2000) != 0 {
		f.setuid[absPath] = true
	}
	if err := f.tw.WriteHeader(outHdr); err != nil {
		return fmt.Errorf("write tar header %q: %w", cleanName, err)
	}
	if outHdr.Size > 0 {
		if _, err := f.scanner.CopyAndScan(absPath, f.tw, tr, outHdr.Size); err != nil {
			return err
		}
	}
	if outHdr.Typeflag != tar.TypeDir {
		f.seenTargets[cleanName] = true
	}
	return nil
}

func (f *saveTarFilter) scanHeaderMetadata(absPath string, hdr *tar.Header) error {
	if err := f.scanner.ScanBytes("", []byte(absPath)); err != nil {
		return err
	}
	if hdr.Linkname != "" {
		if err := f.scanner.ScanBytes(absPath, []byte(hdr.Linkname)); err != nil {
			return err
		}
	}
	if len(hdr.PAXRecords) == 0 {
		return nil
	}
	keys := make([]string, 0, len(hdr.PAXRecords))
	for k := range hdr.PAXRecords {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := f.scanner.ScanBytes(absPath, []byte(k)); err != nil {
			return err
		}
		if err := f.scanner.ScanBytes(absPath, []byte(hdr.PAXRecords[k])); err != nil {
			return err
		}
	}
	return nil
}

func filterAndScanSaveTar(r io.Reader, w io.Writer, cfg SaveStageConfig, lim Limits) (setuid map[string]bool, skipped []api.ImageSaveSkipped, skippedTotal int, err error) {
	scanner := NewSecretScanner(cfg.Secrets, cfg.Sentinels, cfg.Decoys)
	defer scanner.Clear()
	if err := scanner.Validate(); err != nil {
		return nil, nil, 0, err
	}
	f := &saveTarFilter{
		ref: cfg.Ref,
		lim: lim,
		ex: NewSaveExcluder(SaveExcludeConfig{
			GuestHome:      cfg.GuestHome,
			WorkspaceGuest: cfg.WorkspaceGuest,
			StateDirs:      cfg.StateDirs,
			CacheDirs:      cfg.CacheDirs,
			DecoyPaths:     cfg.DecoyPaths,
		}),
		scanner:        scanner,
		tw:             tar.NewWriter(w),
		seenTargets:    map[string]bool{},
		droppedTargets: map[string]string{},
		skippedDirs:    map[string]bool{},
		setuid:         map[string]bool{},
	}

	tr := tar.NewReader(r)
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return nil, nil, 0, badLayer(cfg.Ref, nextErr.Error(), nextErr)
		}
		if err := f.processEntry(hdr, tr); err != nil {
			return nil, nil, 0, err
		}
	}
	if cerr := f.tw.Close(); cerr != nil {
		return nil, nil, 0, fmt.Errorf("finish saved tar stream: %w", cerr)
	}
	sort.Slice(f.skipped, func(i, j int) bool { return f.skipped[i].Path < f.skipped[j].Path })
	return f.setuid, f.skipped, f.skippedTotal, nil
}

func hasSkippedAncestor(absPath string, skippedDirs map[string]bool) bool {
	for cur := filepath.ToSlash(filepath.Dir(absPath)); cur != "/" && cur != "."; cur = filepath.ToSlash(filepath.Dir(cur)) {
		if skippedDirs[cur] {
			return true
		}
	}
	return false
}

func hashFileSHA256(rs io.ReadSeeker) (string, error) {
	if _, err := rs.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("seek staged image for hash: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, rs); err != nil {
		return "", fmt.Errorf("hash staged image: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
