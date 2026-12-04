package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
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

const (
	maxGitSymlinkTargetBytes int64 = 4 << 10
	maxGitSymlinkHops              = 8
	maxGitPathSteps                = 256
)

type gitHeadStepResult struct {
	sum, errCode, errMsg string
	done                 bool
}

func inspectGitHeadOneScript(ctx context.Context, top, rel string) (sum, errCode, errMsg string) {
	var resolved []string
	pending := strings.Split(rel, "/")
	hops, steps := 0, 0

	for len(pending) > 0 {
		seg := pending[0]
		pending = pending[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(resolved) == 0 {
				return "", api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", top, rel)
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		steps++
		if steps > maxGitPathSteps {
			return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: path resolution limit exceeded", top, rel)
		}
		res := stepGitHeadEntry(ctx, top, rel, &resolved, seg, &pending, &hops)
		if res.done {
			return res.sum, res.errCode, res.errMsg
		}
	}
	return "", "", ""
}

func stepGitHeadEntry(ctx context.Context, top, rel string, resolved *[]string, seg string, pending *[]string, hops *int) gitHeadStepResult {
	cand := strings.Join(append(slices.Clone(*resolved), seg), "/")
	mode, objType, oid, found, err := lookupGitHeadEntry(ctx, top, cand)
	if err != nil {
		return gitHeadStepResult{errCode: api.CodeSetupUnreadable, errMsg: fmt.Sprintf("could not read the setup script of %s, %s: %v", top, rel, err), done: true}
	}
	if !found {
		return gitHeadStepResult{done: true}
	}
	if mode == "120000" && objType == "blob" {
		*hops++
		if *hops > maxGitSymlinkHops {
			return gitHeadStepResult{errCode: api.CodeSetupUnreadable, errMsg: fmt.Sprintf("could not read the setup script of %s, %s: too many symlink levels", top, rel), done: true}
		}
		next, code, msg := expandGitHeadSymlink(ctx, top, rel, oid, *pending)
		if code != "" {
			return gitHeadStepResult{errCode: code, errMsg: msg, done: true}
		}
		*pending = next
		return gitHeadStepResult{}
	}
	if mode == "040000" && objType == "tree" {
		*resolved = append(*resolved, seg)
		return gitHeadStepResult{}
	}
	if len(*pending) > 0 || mode != "100755" || objType != "blob" {
		return gitHeadStepResult{done: true}
	}
	sum, code, msg := hashGitHeadExecutable(ctx, top, rel, oid)
	return gitHeadStepResult{sum: sum, errCode: code, errMsg: msg, done: true}
}

func expandGitHeadSymlink(ctx context.Context, top, rel, oid string, pending []string) (next []string, errCode, errMsg string) {
	raw, tooLarge, err := readGitHeadBlobBounded(ctx, top, oid, maxGitSymlinkTargetBytes)
	if tooLarge {
		return nil, api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: symlink target exceeds the 4 KiB limit", top, rel)
	}
	if err != nil {
		return nil, api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", top, rel, err)
	}
	target := string(raw)
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsRune(target, 0) {
		return nil, api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", top, rel)
	}
	parts := strings.Split(target, "/")
	next = make([]string, 0, len(parts)+len(pending))
	next = append(next, parts...)
	next = append(next, pending...)
	return next, "", ""
}

func hashGitHeadExecutable(ctx context.Context, top, rel, oid string) (sum, errCode, errMsg string) {
	digest, tooLarge, err := hashGitHeadBlob(ctx, top, oid, sandbox.MaxSetupScriptBytes)
	if tooLarge {
		return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: script exceeds the 1 MiB limit", top, rel)
	}
	if err != nil {
		return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", top, rel, err)
	}
	return digest, "", ""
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
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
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
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if copyErr != nil {
		return "", false, fmt.Errorf("hash git blob: %w", copyErr)
	}
	if waitErr != nil {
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

func lookupGitHeadEntry(ctx context.Context, top, rel string) (mode, objType, oid string, found bool, err error) {
	out, err := seedGitBytes(ctx, top, nil, "--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", rel)
	if err != nil {
		return "", "", "", false, err
	}
	if len(out) == 0 {
		return "", "", "", false, nil
	}
	entry, _, _ := bytes.Cut(out, []byte{0})
	meta, _, hasTab := bytes.Cut(entry, []byte{'\t'})
	if !hasTab {
		return "", "", "", false, fmt.Errorf("unexpected git ls-tree output for %s", rel)
	}
	fields := strings.Fields(string(meta))
	if len(fields) != 3 {
		return "", "", "", false, fmt.Errorf("unexpected git ls-tree metadata for %s", rel)
	}
	return fields[0], fields[1], fields[2], true, nil
}
