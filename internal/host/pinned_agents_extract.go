package host

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	// maxExtractedAgentBytes caps total uncompressed bytes extracted from a
	// verified agent release archive.
	maxExtractedAgentBytes int64 = 1 << 30 // 1 GiB
	// maxExtractedAgentFiles caps entries scanned or extracted from an archive.
	maxExtractedAgentFiles = 50_000
	// maxTarGzStreamBytes caps total uncompressed bytes scanned across a tar.gz
	// stream (including skipped members before the target binary).
	maxTarGzStreamBytes int64 = 2 << 30 // 2 GiB
	agentMetaFileName         = ".verified.json"
)

type agentExtractMeta struct {
	Kind          string `json:"kind"`
	Version       string `json:"version"`
	Format        string `json:"format"`
	ArchiveSHA256 string `json:"archive_sha256"`
	BinaryName    string `json:"binary_name"`
	BinarySHA256  string `json:"binary_sha256,omitempty"`
	BinarySize    int64  `json:"binary_size,omitempty"`
	EntryRel      string `json:"entry_rel,omitempty"`
	TreeSHA256    string `json:"tree_sha256,omitempty"`
}

func verifyCachedPinnedAgent(ag agents.Agent, asset agents.ReleaseAsset) (PinnedAgent, bool) {
	wantSRI, err := parseSHA512Integrity(asset.Integrity)
	if err != nil {
		return PinnedAgent{}, false
	}
	artefactPath := paths.ArtefactFile(asset.SHA256)
	if !verifyExistingArtefactWithSRI(artefactPath, asset.SHA256, asset.Size, wantSRI) {
		return PinnedAgent{}, false
	}
	binName := ag.Release.BinaryName(firstBinary(ag))
	if binName == "" {
		return PinnedAgent{}, false
	}
	switch ag.Release.Format {
	case agents.ReleaseBinary:
		//nolint:gosec // G302: read-only executable binary mounted RO into uid 1000 sandboxes
		_ = os.Chmod(artefactPath, 0o555)
		return PinnedAgent{
			Kind:       ag.Kind,
			Version:    ag.Release.Version,
			Format:     ag.Release.Format,
			BinaryName: binName,
			SHA256:     asset.SHA256,
			BinaryPath: artefactPath,
		}, true
	case agents.ReleaseTarGz:
		dir := paths.ArtefactAgentDir(ag.Kind, asset.SHA256)
		if pa, ok := verifyExtractedTarGz(dir, ag.Kind, ag.Release.Version, binName, asset.SHA256); ok {
			return pa, true
		}
		return PinnedAgent{}, false
	case agents.ReleaseNPM:
		dir := paths.ArtefactAgentDir(ag.Kind, asset.SHA256)
		if pa, ok := verifyExtractedNPM(dir, ag.Kind, ag.Release.Version, binName, asset.SHA256); ok {
			return pa, true
		}
		return PinnedAgent{}, false
	default:
		return PinnedAgent{}, false
	}
}

func materializeTarGzAgent(ctx context.Context, kind, version, binName string, asset agents.ReleaseAsset, archivePath string) (PinnedAgent, error) {
	targetDir := paths.ArtefactAgentDir(kind, asset.SHA256)
	if pa, ok := verifyExtractedTarGz(targetDir, kind, version, binName, asset.SHA256); ok {
		return pa, nil
	}

	wantMember, err := cleanTarMember(asset.ArchiveMember)
	if err != nil {
		return PinnedAgent{}, UserError("bad_pin", fmt.Sprintf("%s has an invalid archive member %q", kind, asset.ArchiveMember), "Update the host helper.")
	}
	tmpDir, err := os.MkdirTemp(paths.ArtefactsIncomingDir(), "extract-"+kind+"-*")
	if err != nil {
		return PinnedAgent{}, fmt.Errorf("create extract dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = removeReadOnlyTree(tmpDir)
		}
	}()

	binSHA, binSize, err := extractTarGzMember(ctx, archivePath, wantMember, filepath.Join(tmpDir, binName))
	if err != nil {
		return PinnedAgent{}, err
	}
	meta := agentExtractMeta{
		Kind:          kind,
		Version:       version,
		Format:        string(agents.ReleaseTarGz),
		ArchiveSHA256: asset.SHA256,
		BinaryName:    binName,
		BinarySHA256:  binSHA,
		BinarySize:    binSize,
	}
	if err := writeExtractMeta(tmpDir, meta); err != nil {
		return PinnedAgent{}, err
	}
	if err := lockDownTree(tmpDir, map[string]bool{binName: true}); err != nil {
		return PinnedAgent{}, err
	}
	if err := installExtractedDir(tmpDir, targetDir); err != nil {
		return PinnedAgent{}, err
	}
	cleanup = false
	pa, ok := verifyExtractedTarGz(targetDir, kind, version, binName, asset.SHA256)
	if !ok {
		return PinnedAgent{}, UserError("digest_mismatch", fmt.Sprintf("extracted %s binary failed verification", kind), "Retry starting the session.")
	}
	return pa, nil
}

func verifyExtractedTarGz(dir, kind, version, binName, archiveSHA string) (PinnedAgent, bool) {
	meta, ok := readExtractMeta(dir)
	if !ok || meta.Kind != kind || meta.Format != string(agents.ReleaseTarGz) ||
		meta.ArchiveSHA256 != archiveSHA || meta.BinaryName != binName ||
		meta.BinarySHA256 == "" || meta.BinarySize <= 0 {
		return PinnedAgent{}, false
	}
	binPath := filepath.Join(dir, binName)
	if !verifyExistingArtefact(binPath, meta.BinarySHA256, meta.BinarySize) {
		return PinnedAgent{}, false
	}
	return PinnedAgent{
		Kind:       kind,
		Version:    version,
		Format:     agents.ReleaseTarGz,
		BinaryName: binName,
		SHA256:     archiveSHA,
		BinaryPath: binPath,
	}, true
}

func extractTarGzMember(ctx context.Context, archivePath, wantMember, dstPath string) (shaHex string, size int64, err error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", 0, fmt.Errorf("open verified archive: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", 0, UserError("digest_mismatch", fmt.Sprintf("verified archive is not valid gzip: %v", err), "Remove the cached artefact and retry.")
	}
	defer gz.Close()

	lr := &io.LimitedReader{R: gz, N: maxTarGzStreamBytes + 1}
	tr := tar.NewReader(lr)
	entries := 0
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, fmt.Errorf("extract %s cancelled: %w", wantMember, err)
		}
		hdr, rerr := tr.Next()
		if errors.Is(rerr, io.EOF) {
			if lr.N == 0 {
				return "", 0, UserError("runtime_too_big", "verified archive exceeds maximum uncompressed scan size", "Update the host helper.")
			}
			break
		}
		if rerr != nil {
			if lr.N == 0 {
				return "", 0, UserError("runtime_too_big", "verified archive exceeds maximum uncompressed scan size", "Update the host helper.")
			}
			return "", 0, UserError("digest_mismatch", fmt.Sprintf("verified archive is corrupt: %v", rerr), "Remove the cached artefact and retry.")
		}
		entries++
		if entries > maxExtractedAgentFiles {
			return "", 0, UserError("runtime_too_big", "verified archive exceeds maximum entry count", "Update the host helper.")
		}
		cleaned, cerr := cleanTarMember(hdr.Name)
		if cerr != nil || cleaned != wantMember {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return "", 0, UserError("digest_mismatch", fmt.Sprintf("pinned member %q is not a regular file", wantMember), "Update the host helper.")
		}
		if hdr.Size <= 0 || hdr.Size > maxExtractedAgentBytes {
			return "", 0, UserError("runtime_too_big", fmt.Sprintf("pinned member %q size %d is out of bounds", wantMember, hdr.Size), "Update the host helper.")
		}
		return writeTarRegEntry(tr, hdr.Size, wantMember, dstPath)
	}
	return "", 0, UserError("digest_mismatch", fmt.Sprintf("pinned archive member %q was not found in archive", wantMember), "Update the host helper.")
}

func writeTarRegEntry(tr *tar.Reader, wantSize int64, wantMember, dstPath string) (string, int64, error) {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create extracted binary: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(tr, maxExtractedAgentBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return "", 0, fmt.Errorf("extract %s: %w", wantMember, copyErr)
	}
	if closeErr != nil {
		return "", 0, fmt.Errorf("close extracted %s: %w", wantMember, closeErr)
	}
	if n != wantSize {
		return "", 0, UserError("digest_mismatch", fmt.Sprintf("extracted %s was cut short (%d of %d bytes)", wantMember, n, wantSize), "Retry.")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func cleanTarMember(raw string) (string, error) {
	if strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return "", errors.New("unsafe separator")
	}
	trimmed := strings.TrimPrefix(raw, "./")
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", errors.New("absolute path")
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("path traversal")
	}
	return cleaned, nil
}

func hashExtractedTree(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open extracted dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	var files []string
	var walk func(rel string) error
	walk = func(rel string) error {
		f, err := root.Open(rel)
		if err != nil {
			return fmt.Errorf("open %s: %w", rel, err)
		}
		entries, rerr := f.ReadDir(-1)
		_ = f.Close()
		if rerr != nil {
			return fmt.Errorf("readdir %s: %w", rel, rerr)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, de := range entries {
			if rel == "." && de.Name() == agentMetaFileName {
				continue
			}
			child := de.Name()
			if rel != "." {
				child = rel + "/" + de.Name()
			}
			fi, serr := root.Lstat(child)
			if serr != nil {
				return fmt.Errorf("lstat %s: %w", child, serr)
			}
			switch {
			case fi.Mode().IsDir():
				if err := walk(child); err != nil {
					return err
				}
			case fi.Mode().IsRegular():
				files = append(files, child)
			default:
				return fmt.Errorf("unexpected non-regular entry %s", child)
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		f, err := root.Open(rel)
		if err != nil {
			return "", fmt.Errorf("open %s for hashing: %w", rel, err)
		}
		fh := sha256.New()
		n, copyErr := io.Copy(fh, f)
		_ = f.Close()
		if copyErr != nil {
			return "", fmt.Errorf("hash %s: %w", rel, copyErr)
		}
		fmt.Fprintf(h, "%s\x00%d\x00%x\n", rel, n, fh.Sum(nil))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeExtractMeta(dir string, meta agentExtractMeta) error {
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode extract metadata: %w", err)
	}
	b = append(b, '\n')
	//nolint:gosec // G306: read-only verification metadata inside content-addressed agent tree
	if err := os.WriteFile(filepath.Join(dir, agentMetaFileName), b, 0o444); err != nil {
		return fmt.Errorf("write extract metadata: %w", err)
	}
	return nil
}

func readExtractMeta(dir string) (agentExtractMeta, bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return agentExtractMeta{}, false
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(agentMetaFileName)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return agentExtractMeta{}, false
	}
	raw, err := root.ReadFile(agentMetaFileName)
	if err != nil {
		return agentExtractMeta{}, false
	}
	var meta agentExtractMeta
	if json.Unmarshal(raw, &meta) != nil {
		return agentExtractMeta{}, false
	}
	return meta, true
}

func lockDownTree(dir string, execRel map[string]bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open extracted tree: %w", err)
	}
	defer func() { _ = root.Close() }()

	dirs, err := chmodFilesInRoot(root, ".", execRel)
	if err != nil {
		return err
	}
	// Chmod subdirectories deepest-first; keep directories owner-writable
	// (0755) on the host so cache pruning and replacement work without
	// permission errors while sandboxes mount them strictly read-only.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := root.Chmod(dirs[i], 0o755); err != nil {
			return fmt.Errorf("chmod dir %s: %w", dirs[i], err)
		}
	}
	//nolint:gosec // G302: content-addressed agent root mounted RO into uid 1000 sandboxes
	if err := os.Chmod(dir, 0o755); err != nil {
		return fmt.Errorf("chmod root dir: %w", err)
	}
	return nil
}

func chmodFilesInRoot(root *os.Root, rel string, execRel map[string]bool) ([]string, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	entries, rerr := f.ReadDir(-1)
	_ = f.Close()
	if rerr != nil {
		return nil, fmt.Errorf("readdir %s: %w", rel, rerr)
	}
	var dirs []string
	for _, de := range entries {
		child := de.Name()
		if rel != "." {
			child = rel + "/" + de.Name()
		}
		fi, serr := root.Lstat(child)
		if serr != nil {
			return nil, fmt.Errorf("lstat %s: %w", child, serr)
		}
		if fi.Mode().IsDir() {
			dirs = append(dirs, child)
			sub, err := chmodFilesInRoot(root, child, execRel)
			if err != nil {
				return nil, err
			}
			dirs = append(dirs, sub...)
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		mode := os.FileMode(0o444)
		if execRel[child] {
			mode = 0o555
		}
		if err := root.Chmod(child, mode); err != nil {
			return nil, fmt.Errorf("chmod %s: %w", child, err)
		}
	}
	return dirs, nil
}

func installExtractedDir(tmpDir, targetDir string) error {
	parent := filepath.Dir(targetDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create agent cache parent: %w", err)
	}
	if err := swapDirAtomic(tmpDir, targetDir, parent, ".agent-old-"); err != nil {
		return fmt.Errorf("install extracted agent %s: %w", targetDir, err)
	}
	return nil
}

func removeReadOnlyTree(dir string) error {
	if root, err := os.OpenRoot(dir); err == nil {
		makeDirsWritableInRoot(root, ".")
		_ = root.Close()
	}
	//nolint:gosec // G302: restore owner rwx on temporary or stale dir before removal
	_ = os.Chmod(dir, 0o700)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	return nil
}

func makeDirsWritableInRoot(root *os.Root, rel string) {
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	entries, rerr := f.ReadDir(-1)
	_ = f.Close()
	if rerr != nil {
		return
	}
	for _, de := range entries {
		child := de.Name()
		if rel != "." {
			child = rel + "/" + de.Name()
		}
		if fi, err := root.Lstat(child); err == nil && fi.Mode().IsDir() {
			_ = root.Chmod(child, 0o700)
			makeDirsWritableInRoot(root, child)
		}
	}
}
