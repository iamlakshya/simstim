package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// readLaptopSandboxFile reads .<name>/sandbox.toml from top on the laptop with
// the same root-confined regular-file and 1 MiB checks used by the host.
func readLaptopSandboxFile(repo, top string) (*api.RepoSandboxFile, error) {
	sf, err := sandbox.ReadRepoFile(repo, top)
	if err == nil {
		return sf, nil
	}
	var rfe *sandbox.RepoFileError
	if errors.As(err, &rfe) {
		return nil, &UserError{
			Msg:  rfe.Msg,
			Hint: rfe.Hint,
			Code: api.CodeSandboxFileInvalid,
			Kind: KindRefused,
		}
	}
	return nil, &UserError{
		Msg:  err.Error(),
		Hint: "Make " + sandbox.RepoFileRel() + " a readable regular file inside the repository.",
		Code: api.CodeSandboxFileInvalid,
		Kind: KindRefused,
	}
}

// inspectGitHeadSetupScripts reads .<name>/setup, resume and stop from the
// committed HEAD tree of top so clean --seed bundles (without --seed-dirty)
// hash the exact bytes that git bundle will extract inside the sandbox.
func inspectGitHeadSetupScripts(ctx context.Context, top string) *api.RepoSetupScripts {
	var sums [3]string
	kinds := [3]string{"setup", "resume", "stop"}
	for i, kind := range kinds {
		rel := "." + brand.Name + "/" + kind
		sum, errCode, errMsg := inspectGitHeadOneScript(ctx, top, rel)
		if errCode != "" {
			return &api.RepoSetupScripts{
				Repo:         top,
				ErrorCode:    errCode,
				ErrorScript:  rel,
				ErrorMessage: errMsg,
			}
		}
		sums[i] = sum
	}
	if sums[0] == "" && sums[1] == "" && sums[2] == "" {
		return nil
	}
	return &api.RepoSetupScripts{
		Repo:         top,
		Hash:         sandbox.ComputeSetupHashV2(sums[0], sums[1], sums[2]),
		HasSetup:     sums[0] != "",
		HasResume:    sums[1] != "",
		HasStop:      sums[2] != "",
		SetupSHA256:  sums[0],
		ResumeSHA256: sums[1],
	}
}

const maxGitSymlinkTargetBytes int64 = 4 << 10

func inspectGitHeadOneScript(ctx context.Context, top, rel string) (sum, errCode, errMsg string) {
	cur := rel
	for range 8 {
		mode, objType, oid, ok := lookupGitHeadEntry(ctx, top, cur)
		if !ok {
			return "", "", ""
		}
		switch {
		case mode == "100755" && objType == "blob":
			digest, tooLarge, err := hashGitHeadBlob(ctx, top, oid, sandbox.MaxSetupScriptBytes)
			if tooLarge {
				return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: script exceeds the 1 MiB limit", top, rel)
			}
			if err != nil {
				return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", top, rel, err)
			}
			return digest, "", ""
		case mode == "120000" && objType == "blob":
			raw, tooLarge, err := readGitHeadBlobBounded(ctx, top, oid, maxGitSymlinkTargetBytes)
			if tooLarge {
				return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: symlink target exceeds the 4 KiB limit", top, rel)
			}
			if err != nil {
				return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", top, rel, err)
			}
			target := strings.TrimSpace(string(raw))
			if target == "" || strings.HasPrefix(target, "/") {
				return "", api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", top, rel)
			}
			next := path.Clean(path.Join(path.Dir(cur), target))
			if next == "." || next == ".." || strings.HasPrefix(next, "../") {
				return "", api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", top, rel)
			}
			cur = next
		default:
			return "", "", ""
		}
	}
	return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: too many symlink levels", top, rel)
}

func hashGitHeadBlob(ctx context.Context, top, oid string, maxBytes int64) (digest string, tooLarge bool, err error) {
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := seedGitCmd(bctx, top, nil, "cat-file", "blob", oid)
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", false, fmt.Errorf("open git blob stream: %w", err)
	}
	errb := &tailCapBuffer{limit: maxSeedGitStderr}
	cmd.Stderr = errb
	if err := cmd.Start(); err != nil {
		return "", false, fmt.Errorf("start git cat-file: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(stdout, maxBytes+1))
	if n > maxBytes {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		return "", true, nil
	}
	waitErr := cmd.Wait()
	if copyErr != nil {
		return "", false, fmt.Errorf("hash git blob: %w", copyErr)
	}
	if waitErr != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return "", false, errors.New(msg)
		}
		return "", false, fmt.Errorf("git cat-file: %w", waitErr)
	}
	return hex.EncodeToString(h.Sum(nil)), false, nil
}

func readGitHeadBlobBounded(ctx context.Context, top, oid string, maxBytes int64) ([]byte, bool, error) {
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := seedGitCmd(bctx, top, nil, "cat-file", "blob", oid)
	out, stderr, overflow, err := runBoundedCmdOutput(bctx, cancel, cmd, maxBytes)
	if overflow {
		return nil, true, nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if msg := strings.TrimSpace(stderr); msg != "" {
			return nil, false, errors.New(msg)
		}
		return nil, false, err
	}
	return out, false, nil
}

func lookupGitHeadEntry(ctx context.Context, top, rel string) (mode, objType, oid string, ok bool) {
	out, err := seedGitBytes(ctx, top, nil, "ls-tree", "-z", "HEAD", "--", rel)
	if err != nil || len(out) == 0 {
		return "", "", "", false
	}
	entry, _, _ := bytes.Cut(out, []byte{0})
	meta, _, hasTab := bytes.Cut(entry, []byte{'\t'})
	if !hasTab {
		return "", "", "", false
	}
	fields := strings.Fields(string(meta))
	if len(fields) != 3 {
		return "", "", "", false
	}
	return fields[0], fields[1], fields[2], true
}
