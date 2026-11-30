package client

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

func prepareMirrorGitSeed(ctx context.Context, top, tmpDir string, seedMax, cpMax int64, fallbackName, fallbackEmail, mirrorPrivate string, progress SeedProgressFunc) (*PreparedMirrorSeed, error) {
	if seedMax <= 0 {
		seedMax = DefaultSeedMaxBytes
	}
	if cpMax <= 0 {
		cpMax = DefaultCPMaxBytes
	}
	if mirrorPrivate == "" {
		mirrorPrivate = api.MirrorPrivateSkip
	}
	name := filepath.Base(top)
	branch, detached := "HEAD", true
	bundleRef := "HEAD"
	if b, err := seedGitOut(ctx, top, nil, "symbolic-ref", "--quiet", "--short", "HEAD"); err == nil && strings.TrimSpace(b) != "" {
		branch = strings.TrimSpace(b)
		detached = false
		bundleRef = "refs/heads/" + branch
	}

	origin, _ := seedGitOut(ctx, top, nil, "remote", "get-url", "origin")
	userName, _ := seedGitOut(ctx, top, nil, "config", "user.name")
	userEmail, _ := seedGitOut(ctx, top, nil, "config", "user.email")
	userName = api.CleanGitIdentityValue(userName)
	userEmail = api.CleanGitIdentityValue(userEmail)
	if userName == "" {
		userName = fallbackName
	}
	if userEmail == "" {
		userEmail = fallbackEmail
	}

	bundlePath := filepath.Join(tmpDir, "mirror.bundle")
	if _, err := seedGitOut(ctx, top, nil, "bundle", "create", bundlePath, bundleRef); err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not bundle %s: %v", CleanPath(top), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	bst, err := os.Stat(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("stat mirror bundle: %w", err)
	}
	if bst.Size() > seedMax {
		return nil, &UserError{
			Msg:  fmt.Sprintf("seed bundle for %s is %s, above the %s limit", name, formatCopySize(bst.Size()), formatCopySize(seedMax)),
			Hint: "Raise [sandbox] seed_max in config.toml, or clone the repository directly on the host.",
			Code: "seed_too_big",
			Kind: KindRefused,
		}
	}

	// Check uncommitted tracked/staged files with private names: skip and
	// exclude them from the patch by default, or refuse under
	// [sandbox] mirror_private = "refuse" (decision 0067).
	excludedDiff, err := collectMirrorPrivateDiffPaths(ctx, top, mirrorPrivate)
	if err != nil {
		return nil, err
	}

	// Capture uncommitted tracked changes (staged and unstaged) as a binary patch
	// so the sandbox starts on the real HEAD without creating a fake WIP commit.
	diffArgs := []string{"-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "--no-ext-diff", "--no-textconv"}
	if len(excludedDiff) > 0 {
		diffArgs = append(diffArgs, "--no-renames", "HEAD", "--", ".")
		for _, rel := range excludedDiff {
			diffArgs = append(diffArgs, ":(exclude,literal)"+rel)
		}
	} else {
		diffArgs = append(diffArgs, "HEAD")
	}
	patchBytes, err := seedGitBytes(ctx, top, nil, diffArgs...)
	if err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not diff uncommitted changes in %s: %v", CleanPath(top), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	var patchPath string
	patchSize := int64(len(patchBytes))
	if patchSize > cpMax {
		return nil, mirrorDirtyTooBigError(patchSize, cpMax)
	}
	if patchSize > 0 {
		patchPath = filepath.Join(tmpDir, "uncommitted.patch")
		if err := os.WriteFile(patchPath, patchBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write mirror patch: %w", err)
		}
	}

	untrackedFiles, skipped, leftUntracked, untrackedBytes, err := collectMirrorUntracked(ctx, top, patchSize, cpMax, mirrorPrivate)
	if err != nil {
		return nil, err
	}
	if len(untrackedFiles) > 0 {
		emitSeedProgress(progress, SeedProgress{
			Kind:  SeedProgressUntracked,
			Repo:  name,
			Files: slices.Clone(untrackedFiles),
		})
	}
	leftBehind := api.CleanLeftOnLaptop(append(excludedDiff, leftUntracked...))

	return &PreparedMirrorSeed{
		Name:           name,
		Branch:         branch,
		Detached:       detached,
		Origin:         strings.TrimSpace(origin),
		UserName:       userName,
		UserEmail:      userEmail,
		BundlePath:     bundlePath,
		BundleSize:     bst.Size(),
		PatchPath:      patchPath,
		PatchSize:      patchSize,
		UntrackedTop:   top,
		UntrackedFiles: untrackedFiles,
		UntrackedBytes: untrackedBytes,
		Skipped:        skipped,
		LeftOnLaptop:   leftBehind,
	}, nil
}

func collectMirrorPrivateDiffPaths(ctx context.Context, top, mirrorPrivate string) ([]string, error) {
	changedRaw, err := seedGitBytes(ctx, top, nil, "diff", "--name-only", "-z", "--diff-filter=ACMR", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("list changed files in %s: %w", top, err)
	}
	var excluded []string
	for _, rel := range splitNULPaths(changedRaw) {
		full := filepath.Join(top, filepath.FromSlash(rel))
		fi, _ := os.Lstat(full)
		if why := checkMirrorEntrySensitive(full, rel, fi); why != "" {
			if mirrorPrivate == api.MirrorPrivateRefuse {
				return nil, &UserError{
					Msg:  fmt.Sprintf("refused to mirror changed file %s: %s", CleanPath(rel), why),
					Hint: "Unstage or revert private files, pass secrets through [secrets], or set [sandbox] mirror_private = \"skip\".",
					Code: "copy_sensitive",
					Kind: KindRefused,
				}
			}
			excluded = append(excluded, rel)
		}
	}
	sort.Strings(excluded)
	return excluded, nil
}

func collectMirrorUntracked(ctx context.Context, top string, patchSize, cpMax int64, mirrorPrivate string) (files, skipped, leftBehind []string, totalBytes int64, err error) {
	untrackedRaw, err := seedGitBytes(ctx, top, nil, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("list untracked files in %s: %w", top, err)
	}
	candidates := splitNULPaths(untrackedRaw)
	sort.Strings(candidates)

	repoRoot, err := os.OpenRoot(top)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("open repository %s: %w", top, err)
	}
	defer repoRoot.Close()

	for _, rel := range candidates {
		fi, serr := repoRoot.Lstat(rel)
		if serr != nil {
			continue
		}
		full := filepath.Join(top, filepath.FromSlash(rel))
		if why := checkMirrorEntrySensitive(full, rel, fi); why != "" {
			if mirrorPrivate == api.MirrorPrivateRefuse {
				return nil, nil, nil, 0, &UserError{
					Msg:  fmt.Sprintf("refused to mirror untracked file %s: %s", CleanPath(rel), why),
					Hint: "Add private files to .gitignore, remove them, or set [sandbox] mirror_private = \"skip\".",
					Code: "copy_sensitive",
					Kind: KindRefused,
				}
			}
			leftBehind = append(leftBehind, rel)
			continue
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			skipped = append(skipped, rel+" (symbolic link)")
			continue
		}
		if !fi.Mode().IsRegular() {
			skipped = append(skipped, rel+" (special file)")
			continue
		}
		if len(files)+1 > DefaultCPMaxEntries {
			return nil, nil, nil, 0, &UserError{
				Msg:  fmt.Sprintf("untracked files exceed the %d-file limit", DefaultCPMaxEntries),
				Hint: "Commit or ignore build artefacts before starting the session.",
				Code: "cp_too_big",
				Kind: KindRefused,
			}
		}
		totalBytes += fi.Size()
		if patchSize+totalBytes > cpMax {
			return nil, nil, nil, 0, mirrorDirtyTooBigError(patchSize+totalBytes, cpMax)
		}
		files = append(files, rel)
	}
	return files, skipped, leftBehind, totalBytes, nil
}

func mirrorDirtyTooBigError(size, maxBytes int64) error {
	return &UserError{
		Msg:  fmt.Sprintf("uncommitted and untracked changes hold %s, above sandbox.cp_max (%s)", formatCopySize(size), formatCopySize(maxBytes)),
		Hint: "Commit or ignore large files, or raise [sandbox] cp_max in config.toml.",
		Code: "cp_too_big",
		Kind: KindRefused,
	}
}
