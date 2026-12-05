package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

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
	} else if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}

	origin, _ := seedGitOut(ctx, top, nil, "remote", "get-url", "origin")
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	userName, _ := seedGitOut(ctx, top, nil, "config", "user.name")
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	userEmail, _ := seedGitOut(ctx, top, nil, "config", "user.email")
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	userName = api.CleanGitIdentityValue(userName)
	userEmail = api.CleanGitIdentityValue(userEmail)
	if userName == "" {
		userName = fallbackName
	}
	if userEmail == "" {
		userEmail = fallbackEmail
	}

	bundlePath := filepath.Join(tmpDir, "mirror.bundle")
	bundleSize, err := createBoundedGitBundle(ctx, top, top, bundleRef, bundlePath, seedMax, name)
	if err != nil {
		return nil, err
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
	patchPath, patchSize, err := streamGitDiffToFile(ctx, top, filepath.Join(tmpDir, "uncommitted.patch"), cpMax, diffArgs...)
	if err != nil {
		return nil, err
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
		BundleSize:     bundleSize,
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
	homeDir, explicitHome := homeDirFromContext(ctx)
	changedRaw, err := seedGitBytes(ctx, top, nil, "diff", "--name-only", "-z", "--diff-filter=ACMRTU", "HEAD")
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, fmt.Errorf("list changed files in %s: %w", top, err)
	}
	var excluded []string
	for _, rel := range splitNULPaths(changedRaw) {
		full := filepath.Join(top, filepath.FromSlash(rel))
		fi, _ := os.Lstat(full)
		if why := checkMirrorEntrySensitiveInHome(full, rel, fi, homeDir, explicitHome); why != "" {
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
	homeDir, explicitHome := homeDirFromContext(ctx)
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
		if why := checkMirrorEntrySensitiveInHome(full, rel, fi, homeDir, explicitHome); why != "" {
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

// streamGitDiffToFile streams `git diff --binary` stdout directly to dstPath,
// cancelling git as soon as output exceeds cpMax so oversized binary changes
// never accumulate in laptop memory.
func streamGitDiffToFile(ctx context.Context, top, dstPath string, cpMax int64, diffArgs ...string) (patchPath string, patchSize int64, err error) {
	outFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create mirror patch: %w", err)
	}
	keep := false
	fileClosed := false
	defer func() {
		if !fileClosed {
			_ = outFile.Close()
		}
		if !keep {
			_ = os.Remove(dstPath)
		}
	}()

	dctx, dcancel := context.WithCancel(ctx)
	defer dcancel()

	cmd := seedGitCmd(dctx, top, nil, diffArgs...)
	cmd.WaitDelay = 2 * time.Second
	var errBuf bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &errBuf, max: 64 << 10}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", 0, fmt.Errorf("open git diff pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return "", 0, cerr
		}
		return "", 0, &UserError{
			Msg:  fmt.Sprintf("could not diff uncommitted changes in %s: %v", CleanPath(top), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}

	buf := make([]byte, 32<<10)
	var written int64
	var readErr, writeErr error
	exceeded := false
	for {
		n, rerr := stdout.Read(buf)
		if n > 0 {
			if written+int64(n) > cpMax {
				written += int64(n)
				exceeded = true
				dcancel()
				_ = stdout.Close()
				break
			}
			if _, werr := outFile.Write(buf[:n]); werr != nil {
				writeErr = werr
				dcancel()
				_ = stdout.Close()
				break
			}
			written += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			readErr = rerr
			dcancel()
			break
		}
	}
	closeErr := outFile.Close()
	fileClosed = true
	waitErr := cmd.Wait()

	if err := checkGitDiffStreamResult(ctx, top, cpMax, written, exceeded, writeErr, closeErr, readErr, waitErr, errBuf.String()); err != nil {
		return "", 0, err
	}
	if written == 0 {
		return "", 0, nil
	}
	keep = true
	return dstPath, written, nil
}

func checkGitDiffStreamResult(ctx context.Context, top string, cpMax, written int64, exceeded bool, writeErr, closeErr, readErr, waitErr error, stderr string) error {
	if exceeded {
		return mirrorDirtyTooBigError(written, cpMax)
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if writeErr != nil {
		return fmt.Errorf("write mirror patch: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close mirror patch: %w", closeErr)
	}
	if readErr != nil {
		return fmt.Errorf("read git diff in %s: %w", CleanPath(top), readErr)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = waitErr.Error()
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not diff uncommitted changes in %s: %v", CleanPath(top), CleanLine(msg)),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	return nil
}
