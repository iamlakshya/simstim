package host

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/paths"
)

var safeEntryRelPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

func materializeNPMAgent(ctx context.Context, kind, version, binName string, asset agents.ReleaseAsset, archivePath string) (PinnedAgent, error) {
	if err := ctx.Err(); err != nil {
		return PinnedAgent{}, err
	}
	targetDir := paths.ArtefactAgentDir(kind, asset.SHA256)
	if pa, ok := verifyExtractedNPM(targetDir, kind, version, binName, asset.SHA256); ok {
		return pa, nil
	}

	entryRel, err := cleanNPMEntrypoint(asset.Entrypoint)
	if err != nil {
		return PinnedAgent{}, UserError("bad_pin", fmt.Sprintf("%s has an invalid npm entrypoint %q", kind, asset.Entrypoint), "Update the host helper.")
	}
	tmpDir, err := os.MkdirTemp(paths.ArtefactsIncomingDir(), "extract-"+kind+"-*")
	if err != nil {
		return PinnedAgent{}, fmt.Errorf("create npm extract dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = removeSessionDir(tmpDir)
		}
	}()

	pkgDir := filepath.Join(tmpDir, "package")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		return PinnedAgent{}, fmt.Errorf("create package dir: %w", err)
	}
	if err := extractNPMTarball(ctx, archivePath, pkgDir); err != nil {
		return PinnedAgent{}, err
	}

	pkgRoot, err := os.OpenRoot(pkgDir)
	if err != nil {
		return PinnedAgent{}, fmt.Errorf("open extracted package: %w", err)
	}
	fi, serr := pkgRoot.Lstat(entryRel)
	_ = pkgRoot.Close()
	if serr != nil || !fi.Mode().IsRegular() {
		return PinnedAgent{}, UserError("digest_mismatch", fmt.Sprintf("npm package for %s is missing entrypoint %s", kind, entryRel), "Update the host helper.")
	}

	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return PinnedAgent{}, fmt.Errorf("create npm bin dir: %w", err)
	}
	wrapper := fmt.Sprintf("#!/bin/sh\nexec /opt/agents/pkg/%s/%s \"$@\"\n", kind, entryRel)
	wrapperPath := filepath.Join(binDir, binName)
	if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o600); err != nil {
		return PinnedAgent{}, fmt.Errorf("write npm launcher: %w", err)
	}

	treeSHA, err := hashExtractedTree(tmpDir)
	if err != nil {
		return PinnedAgent{}, fmt.Errorf("hash extracted npm tree: %w", err)
	}
	meta := agentExtractMeta{
		Kind:          kind,
		Version:       version,
		Format:        string(agents.ReleaseNPM),
		ArchiveSHA256: asset.SHA256,
		BinaryName:    binName,
		EntryRel:      entryRel,
		TreeSHA256:    treeSHA,
	}
	if err := writeExtractMeta(tmpDir, meta); err != nil {
		return PinnedAgent{}, err
	}
	execRel := map[string]bool{
		path.Join("bin", binName):      true,
		path.Join("package", entryRel): true,
	}
	if err := lockDownTree(tmpDir, execRel); err != nil {
		return PinnedAgent{}, err
	}
	if err := installExtractedDir(tmpDir, targetDir); err != nil {
		return PinnedAgent{}, err
	}
	cleanup = false
	pa, ok := verifyExtractedNPM(targetDir, kind, version, binName, asset.SHA256)
	if !ok {
		return PinnedAgent{}, UserError("digest_mismatch", fmt.Sprintf("extracted npm package for %s failed verification", kind), "Retry starting the session.")
	}
	return pa, nil
}

func verifyExtractedNPM(dir, kind, version, binName, archiveSHA string) (PinnedAgent, bool) {
	meta, ok := readExtractMeta(dir)
	if !ok || meta.Kind != kind || meta.Format != string(agents.ReleaseNPM) ||
		meta.ArchiveSHA256 != archiveSHA || meta.BinaryName != binName ||
		meta.TreeSHA256 == "" || meta.EntryRel == "" {
		return PinnedAgent{}, false
	}
	gotTree, err := hashExtractedTree(dir)
	if err != nil || gotTree != meta.TreeSHA256 {
		return PinnedAgent{}, false
	}
	return PinnedAgent{
		Kind:       kind,
		Version:    version,
		Format:     agents.ReleaseNPM,
		BinaryName: binName,
		SHA256:     archiveSHA,
		BinaryPath: filepath.Join(dir, "bin", binName),
		PackageDir: filepath.Join(dir, "package"),
		EntryRel:   meta.EntryRel,
	}, true
}

func extractNPMTarball(ctx context.Context, archivePath, pkgDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open verified npm tarball: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return UserError("digest_mismatch", fmt.Sprintf("verified npm tarball is not valid gzip: %v", err), "Remove the cached artefact and retry.")
	}
	defer gz.Close()

	root, err := os.OpenRoot(pkgDir)
	if err != nil {
		return fmt.Errorf("open package extract root: %w", err)
	}
	defer func() { _ = root.Close() }()

	stream := &io.LimitedReader{R: gz, N: maxTarGzStreamBytes + 1}
	tr := tar.NewReader(stream)
	var totalBytes int64
	fileCount := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, rerr := tr.Next()
		if stream.N == 0 {
			return UserError("runtime_too_big", "npm tarball exceeds maximum decompressed stream size", "Update the host helper.")
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return UserError("digest_mismatch", fmt.Sprintf("verified npm tarball is corrupt: %v", rerr), "Remove the cached artefact and retry.")
		}
		if err := extractNPMTarEntry(root, tr, hdr, &fileCount, &totalBytes); err != nil {
			if stream.N == 0 {
				return UserError("runtime_too_big", "npm tarball exceeds maximum decompressed stream size", "Update the host helper.")
			}
			return err
		}
		if stream.N == 0 {
			return UserError("runtime_too_big", "npm tarball exceeds maximum decompressed stream size", "Update the host helper.")
		}
	}
}

func extractNPMTarEntry(root *os.Root, tr *tar.Reader, hdr *tar.Header, fileCount *int, totalBytes *int64) error {
	*fileCount++
	if *fileCount > maxExtractedAgentFiles {
		return UserError("runtime_too_big", "npm tarball exceeds maximum entry count", "Update the host helper.")
	}
	if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
		return nil
	}
	cleaned, cerr := cleanTarMember(hdr.Name)
	if cerr != nil {
		return UserError("digest_mismatch", fmt.Sprintf("npm tarball has unsafe path %q", hdr.Name), "Update the host helper.")
	}
	if cleaned == "package" {
		if hdr.Typeflag != tar.TypeDir {
			return UserError("digest_mismatch", fmt.Sprintf("npm tarball root entry %q has unsupported type %q", hdr.Name, hdr.Typeflag), "Update the host helper.")
		}
		return nil
	}
	rel, ok := strings.CutPrefix(cleaned, "package/")
	if !ok || rel == "" {
		return UserError("digest_mismatch", fmt.Sprintf("npm tarball entry %q is outside package/", hdr.Name), "Update the host helper.")
	}
	if hdr.Typeflag == tar.TypeDir {
		if err := root.MkdirAll(rel, 0o700); err != nil {
			return fmt.Errorf("create npm dir %s: %w", rel, err)
		}
		return nil
	}
	if hdr.Typeflag != tar.TypeReg {
		return UserError("digest_mismatch", fmt.Sprintf("npm tarball contains unsupported entry type %q at %s", hdr.Typeflag, rel), "Update the host helper.")
	}
	if hdr.Size < 0 || hdr.Size > maxExtractedAgentBytes-*totalBytes {
		return UserError("runtime_too_big", "npm tarball exceeds maximum uncompressed size", "Update the host helper.")
	}
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create parent dir %s: %w", dir, err)
		}
	}
	out, oerr := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if oerr != nil {
		return fmt.Errorf("create npm file %s: %w", rel, oerr)
	}
	n, copyErr := io.Copy(out, io.LimitReader(tr, hdr.Size+1))
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("extract npm file %s: %w", rel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close npm file %s: %w", rel, closeErr)
	}
	if n != hdr.Size {
		return UserError("digest_mismatch", fmt.Sprintf("npm file %s was cut short", rel), "Retry.")
	}
	*totalBytes += n
	return nil
}

func cleanNPMEntrypoint(raw string) (string, error) {
	cleaned, err := cleanTarMember(raw)
	if err != nil {
		return "", err
	}
	rel, ok := strings.CutPrefix(cleaned, "package/")
	if !ok || rel == "" {
		return "", errors.New("entrypoint must start with package/")
	}
	if !safeEntryRelPattern.MatchString(rel) {
		return "", errors.New("entrypoint has unsafe characters")
	}
	return rel, nil
}
