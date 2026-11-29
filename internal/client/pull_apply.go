package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/review"
)

// pullEmptyTreeHash is git's well-known SHA-1 of the empty tree, used when a
// pulled bundle has no common merge-base with local HEAD.
const pullEmptyTreeHash = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// PullDiffStat holds the laptop-computed diffstat of a staged or pulled bundle
// relative to the merge-base with local HEAD.
type PullDiffStat struct {
	Files      int
	Insertions int
	Deletions  int
}

// StagePullBundle fetches session s's git bundle into the local quarantine ref,
// computes its diffstat against the merge-base with HEAD, and runs the laptop
// flagged-file review without moving any local branch or touching the working
// tree (decision 0067). Pass the returned result to ApplyStagedPullBundle to
// update a branch or apply the diff to the working tree without a second fetch.
func StagePullBundle(ctx context.Context, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return PullBundleResult{}, err
	}
	return StagePullBundleOn(ctx, t, h, s, opt)
}

// StagePullBundleOn runs StagePullBundle over an explicit Transport.
func StagePullBundleOn(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	if err := validatePullApplyOptions(opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultPullMaxBytes
	}
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	base, _ := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", "HEAD")

	hdr, tmpPath, err := fetchBundleStream(ctx, t, h, s, api.PullBundleArgs{
		Base:         base,
		MaxBytes:     opt.MaxBytes,
		Repo:         opt.Repo,
		IncludeDirty: opt.IncludeDirty,
	})
	if err != nil {
		return PullBundleResult{}, err
	}
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	into, _, _, err := validatePullHeader(ctx, opt, h, &hdr)
	if err != nil {
		return PullBundleResult{}, err
	}
	if hdr.Empty {
		return emptyPullResult(hdr, into), nil
	}

	hdr, tmpPath, err = verifyOrRetryBundle(ctx, t, h, s, opt, hdr, tmpPath)
	if err != nil {
		return PullBundleResult{}, err
	}
	var srcRef, qTail string
	into, srcRef, qTail, err = validatePullHeader(ctx, opt, h, &hdr)
	if err != nil {
		return PullBundleResult{}, err
	}
	if hdr.Empty {
		return emptyPullResult(hdr, into), nil
	}

	qRef := fmt.Sprintf("refs/%s/sessions/%s/%s/%s", brand.Name, h.Name, s.ID, qTail)
	prevQSHAs := sessionQuarantineSHAs(ctx, opt.LocalRepo, h.Name, s.ID)

	refspec := "+" + srcRef + ":" + qRef
	if err := localGitRun(ctx, opt.LocalRepo,
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"fetch", "--no-tags", tmpPath, refspec,
	); err != nil {
		return PullBundleResult{}, &UserError{
			Msg:  "git fetch from bundle failed: " + CleanLine(err.Error()),
			Hint: "Check the repository on " + h.Name + ".",
			Code: "fetch_failed",
		}
	}

	qSHA, err := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", qRef)
	if err != nil {
		return PullBundleResult{}, fmt.Errorf("resolve %s: %w", qRef, err)
	}

	reviewBase := ""
	if base != "" {
		if mb, err := localGitOut(ctx, opt.LocalRepo, "merge-base", base, qRef); err == nil && mb != "" {
			reviewBase = mb
		}
	}
	stat := computePullDiffStat(ctx, opt.LocalRepo, reviewBase, qRef)
	rev, err := review.ReviewGitDiffWithOptions(ctx, opt.LocalRepo, reviewBase, qRef, review.Options{
		Secrets: opt.Secrets,
	})
	if err != nil {
		return PullBundleResult{}, fmt.Errorf("review pulled changes: %w", err)
	}

	commitHead := hdr.CommitHead
	if commitHead == "" && !hdr.HasDirty {
		commitHead = qSHA
	}
	commits := computeLocalCommits(ctx, opt.LocalRepo, base, commitHead, qRef, hdr.HasDirty, hdr.Commits)

	return PullBundleResult{
		Branch:             hdr.Repo.Branch,
		Into:               into,
		Head:               qSHA,
		CommitHead:         commitHead,
		QuarantineRef:      qRef,
		ReviewBase:         reviewBase,
		Dirty:              hdr.Repo.Dirty,
		Commits:            commits,
		HasDirty:           hdr.HasDirty,
		Stat:               stat,
		Review:             rev,
		prevQuarantineSHAs: prevQSHAs,
	}, nil
}

// ApplyStagedPullBundle enforces the review decision on a staged pull result
// and either applies its diff to the working tree (opt.Apply) or moves the
// local branch ref (opt.Into / staged.Into).
func ApplyStagedPullBundle(ctx context.Context, h Host, s *Session, staged PullBundleResult, opt PullBundleOptions) (PullBundleResult, error) {
	if err := validatePullApplyOptions(opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	if staged.NothingNew {
		return staged, nil
	}
	if err := enforcePullReview(h, s, staged.ReviewBase, staged.QuarantineRef, staged.Review, opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.Apply {
		applied, err := applyPulledDiffToWorktree(ctx, opt.LocalRepo, staged.ReviewBase, staged.QuarantineRef)
		if err != nil {
			return PullBundleResult{}, err
		}
		staged.Into = ""
		staged.Applied = applied
		if !applied {
			staged.NothingNew = true
		}
		return staged, nil
	}
	into := opt.Into
	if into == "" {
		into = staged.Into
	}
	qSHA, ahead, err := applyPulledBranch(ctx, opt, h, s.ID, staged.Branch, into, staged.QuarantineRef, staged.prevQuarantineSHAs)
	if err != nil {
		return PullBundleResult{}, err
	}
	staged.Into = into
	staged.Head = qSHA
	staged.Ahead = ahead
	return staged, nil
}

func validatePullApplyOptions(opt PullBundleOptions) error {
	if !opt.Apply {
		return nil
	}
	if opt.Into != "" {
		return &UserError{
			Msg:  "--apply and --into cannot be used together",
			Hint: "Drop --into to apply to the working tree, or drop --apply to update a branch.",
			Code: "usage",
			Kind: KindUsage,
		}
	}
	if opt.Force {
		return &UserError{
			Msg:  "--apply and --force cannot be used together",
			Hint: "Drop --force when applying to the working tree.",
			Code: "usage",
			Kind: KindUsage,
		}
	}
	return nil
}

func computePullDiffStat(ctx context.Context, repoDir, reviewBase, qRef string) PullDiffStat {
	diffBase := reviewBase
	if diffBase == "" {
		diffBase = pullEmptyTreeHash
	}
	out, err := localGitRawOut(ctx, repoDir, "diff-tree", "-r", "-M", "--no-commit-id", "--numstat", "-z", diffBase, qRef, "--")
	if err != nil || len(out) == 0 {
		return PullDiffStat{}
	}
	return parseDiffNumstatZ(out)
}

func parseDiffNumstatZ(raw []byte) PullDiffStat {
	var stat PullDiffStat
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i < len(parts); i++ {
		if len(parts[i]) == 0 {
			continue
		}
		fields := bytes.SplitN(parts[i], []byte{'\t'}, 3)
		if len(fields) < 3 {
			continue
		}
		stat.Files++
		if n, err := strconv.Atoi(string(fields[0])); err == nil && n > 0 {
			stat.Insertions += n
		}
		if n, err := strconv.Atoi(string(fields[1])); err == nil && n > 0 {
			stat.Deletions += n
		}
		if len(fields[2]) == 0 {
			// Rename/copy entry in --numstat -z is followed by old and new paths.
			i += 2
		}
	}
	return stat
}

func computeLocalCommits(ctx context.Context, repoDir, base, commitHead, qRef string, hasDirty bool, fallback int) int {
	target := qRef
	if hasDirty {
		if isHexOID(commitHead) {
			target = commitHead
		} else if parent, err := localGitOut(ctx, repoDir, "rev-parse", "--verify", qRef+"^"); err == nil && parent != "" {
			target = parent
		} else {
			return 0
		}
	}
	var out string
	var err error
	if isHexOID(base) {
		out, err = localGitOut(ctx, repoDir, "rev-list", "--count", target, "^"+base, "--")
	} else {
		out, err = localGitOut(ctx, repoDir, "rev-list", "--count", target, "--")
	}
	if err != nil {
		return fallback
	}
	n, perr := strconv.Atoi(strings.TrimSpace(out))
	if perr != nil {
		return fallback
	}
	return n
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func applyPulledDiffToWorktree(ctx context.Context, repoDir, reviewBase, qRef string) (bool, error) {
	inside, err := localGitOut(ctx, repoDir, "rev-parse", "--is-inside-work-tree")
	if err != nil || inside != "true" {
		return false, &UserError{
			Msg:  "cannot use --apply without a git working tree",
			Hint: "Run pull --apply inside a working tree, or omit --apply to update a branch.",
			Code: "no_worktree",
		}
	}
	repoRoot, err := localGitOut(ctx, repoDir, "rev-parse", "--show-toplevel")
	if err != nil || repoRoot == "" {
		repoRoot = repoDir
	}
	if existing := unmergedFiles(ctx, repoRoot); len(existing) > 0 {
		return false, &UserError{
			Msg:  "this working tree already has unresolved conflicts: " + strings.Join(existing, ", "),
			Hint: "Resolve the existing conflicts first, then run pull --apply again.",
			Code: "apply_conflict",
		}
	}

	diffBase := reviewBase
	if diffBase == "" {
		diffBase = pullEmptyTreeHash
	}
	patch, err := localGitRawOut(ctx, repoRoot,
		"diff-tree", "-r", "-p", "-M",
		"--binary", "--full-index",
		"--no-textconv", "--no-ext-diff", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/",
		diffBase, qRef, "--",
	)
	if err != nil {
		return false, &UserError{
			Msg:  "could not compute diff to apply: " + CleanLine(err.Error()),
			Hint: "Inspect the fetched changes with git diff " + qRef + ".",
			Code: "apply_failed",
		}
	}
	if len(patch) == 0 {
		return false, nil
	}

	cmd := exec.CommandContext(ctx, "git",
		"-C", repoRoot,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotePath=false",
		"apply", "--3way", "--whitespace=nowarn",
	)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.Stdin = bytes.NewReader(patch)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, buildApplyConflictError(ctx, repoRoot, qRef, stdout.String()+"\n"+stderr.String(), err)
	}
	return true, nil
}

func buildApplyConflictError(ctx context.Context, repoRoot, qRef, combined string, runErr error) error {
	unmerged := unmergedFiles(ctx, repoRoot)
	fromOutput := parseGitApplyConflictPaths(combined)
	seen := make(map[string]bool, len(unmerged)+len(fromOutput))
	var conflicts []string
	for _, list := range [][]string{unmerged, fromOutput} {
		for _, p := range list {
			c := CleanPath(p)
			if c != "" && !seen[c] {
				seen[c] = true
				conflicts = append(conflicts, c)
			}
		}
	}
	sort.Strings(conflicts)

	if len(conflicts) == 0 {
		detail := CleanLine(strings.TrimSpace(combined))
		if detail == "" {
			detail = CleanLine(runErr.Error())
		}
		return &UserError{
			Msg:  "could not apply changes to the working tree: " + detail,
			Hint: "Inspect the fetched changes with git diff " + qRef + ", or pull into a branch without --apply.",
			Code: "apply_conflict",
		}
	}

	data, _ := json.Marshal(struct {
		Conflicts []string `json:"conflicts"`
	}{Conflicts: conflicts})

	word := "files"
	if len(conflicts) == 1 {
		word = "file"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "could not apply cleanly; %d %s with conflicts:\n", len(conflicts), word)
	for _, f := range conflicts {
		fmt.Fprintf(&b, "  %s\n", f)
	}
	b.WriteString("The fetched changes stay in " + qRef + ".")

	hint := "Your working tree was left unchanged. Pull into a branch without --apply and merge with git merge."
	if len(unmerged) > 0 {
		hint = "Resolve the conflicts in those files (see git status), or discard them and pull into a branch without --apply."
	}
	return &UserError{
		Msg:  b.String(),
		Hint: hint,
		Code: "apply_conflict",
		Data: data,
	}
}

func unmergedFiles(ctx context.Context, repoRoot string) []string {
	out, err := localGitRawOut(ctx, repoRoot, "-c", "core.quotePath=false", "-c", "diff.relative=false", "diff", "--no-color", "--no-ext-diff", "--name-only", "--diff-filter=U", "-z")
	if err != nil || len(out) == 0 {
		return nil
	}
	var files []string
	for _, part := range bytes.Split(out, []byte{0}) {
		if p := CleanPath(string(part)); p != "" {
			files = append(files, p)
		}
	}
	sort.Strings(files)
	return files
}

func parseGitApplyConflictPaths(output string) []string {
	seen := map[string]bool{}
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		p := extractApplyConflictPath(strings.TrimSpace(line))
		if p == "" {
			continue
		}
		c := CleanPath(p)
		if c != "" && !seen[c] {
			seen[c] = true
			paths = append(paths, c)
		}
	}
	sort.Strings(paths)
	return paths
}

func extractApplyConflictPath(line string) string {
	switch {
	case strings.HasPrefix(line, "Applied patch to '") && strings.HasSuffix(line, "' with conflicts."):
		return strings.TrimSuffix(strings.TrimPrefix(line, "Applied patch to '"), "' with conflicts.")
	case strings.HasPrefix(line, "U "):
		return strings.TrimSpace(strings.TrimPrefix(line, "U "))
	case strings.HasPrefix(line, "error: binary patch does not apply to '") && strings.HasSuffix(line, "'"):
		return strings.TrimSuffix(strings.TrimPrefix(line, "error: binary patch does not apply to '"), "'")
	case strings.HasPrefix(line, "error: cannot read the current contents of '") && strings.HasSuffix(line, "'"):
		return strings.TrimSuffix(strings.TrimPrefix(line, "error: cannot read the current contents of '"), "'")
	case strings.HasPrefix(line, "error: patch failed: "):
		rest := strings.TrimPrefix(line, "error: patch failed: ")
		if idx := strings.LastIndexByte(rest, ':'); idx > 0 {
			if _, err := strconv.Atoi(rest[idx+1:]); err == nil {
				return rest[:idx]
			}
		}
		return rest
	case strings.HasPrefix(line, "error: "):
		rest := strings.TrimPrefix(line, "error: ")
		for _, suffix := range []string{
			": patch does not apply",
			": already exists in working directory",
			": already exists in index",
			": does not exist in index",
			": No such file or directory",
			": does not match index",
		} {
			if strings.HasSuffix(rest, suffix) {
				return strings.TrimSuffix(rest, suffix)
			}
		}
	}
	return ""
}
