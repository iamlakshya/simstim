package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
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
	err := supply.ExtractTarGzDir(ctx, archivePath, pkgDir, supply.ExtractTarGzOptions{
		MaxEntries:       maxExtractedAgentFiles,
		MaxBytes:         maxExtractedAgentBytes,
		MaxExpandedBytes: maxTarGzStreamBytes,
		AllowSymlinks:    false,
		RequiredPrefix:   "package",
		DirMode:          0o700,
		FileMode:         0o600,
	})
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, supply.ErrArchiveTooLarge):
		return UserError("runtime_too_big", err.Error(), "Update the host helper.")
	case errors.Is(err, supply.ErrArchiveInvalid):
		return UserError("digest_mismatch", err.Error(), "Remove the cached artefact and retry.")
	default:
		return fmt.Errorf("extract npm tarball: %w", err)
	}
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
