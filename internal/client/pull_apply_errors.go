package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// checkApplyUnstagedTouchedFiles returns the sorted repo-relative paths that
// both appear in the diff diffBase..qRef and have unstaged local changes in the
// working tree relative to the index.
func checkApplyUnstagedTouchedFiles(ctx context.Context, repoRoot, diffBase, qRef string) []string {
	touchedOut, err := localGitRawOut(ctx, repoRoot,
		"-c", "core.quotePath=false",
		"-c", "diff.relative=false",
		"diff-tree", "-r", "--no-commit-id", "--name-only", "-z",
		diffBase, qRef, "--",
	)
	if err != nil || len(touchedOut) == 0 {
		return nil
	}
	touched := make(map[string]bool)
	for _, part := range bytes.Split(touchedOut, []byte{0}) {
		if p := CleanPath(string(part)); p != "" {
			touched[p] = true
		}
	}
	if len(touched) == 0 {
		return nil
	}

	unstagedOut, err := localGitRawOut(ctx, repoRoot,
		"-c", "core.quotePath=false",
		"-c", "diff.relative=false",
		"diff", "--no-color", "--no-ext-diff", "--name-only", "-z", "--",
	)
	if err != nil || len(unstagedOut) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var dirty []string
	for _, part := range bytes.Split(unstagedOut, []byte{0}) {
		p := CleanPath(string(part))
		if p != "" && touched[p] && !seen[p] {
			seen[p] = true
			dirty = append(dirty, p)
		}
	}
	sort.Strings(dirty)
	return dirty
}

func buildApplyDirtyError(files []string) error {
	cleaned := make([]string, 0, len(files))
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		c := CleanPath(f)
		if c != "" && !seen[c] {
			seen[c] = true
			cleaned = append(cleaned, c)
		}
	}
	sort.Strings(cleaned)

	data, _ := json.Marshal(struct {
		Files []string `json:"files"`
	}{Files: cleaned})

	msg := "touched files have changes that are not staged"
	switch len(cleaned) {
	case 1:
		msg = cleaned[0] + " has changes that are not staged"
	default:
		if len(cleaned) > 1 {
			msg = strings.Join(cleaned, ", ") + " have changes that are not staged"
		}
	}

	quoted := make([]string, len(cleaned))
	needsSep := false
	for i, f := range cleaned {
		if strings.HasPrefix(f, "-") {
			needsSep = true
		}
		quoted[i] = ShellQuote(f)
	}
	addCmd := "git add"
	if len(quoted) > 0 {
		if needsSep {
			addCmd += " --"
		}
		addCmd += " " + strings.Join(quoted, " ")
	}
	return &UserError{
		Msg:  msg,
		Hint: fmt.Sprintf("Stage or commit them (%s), then run pull --apply again; or pull into a branch without --apply.", addCmd),
		Code: "apply_dirty",
		Data: data,
	}
}

func parseGitApplyIndexMismatchPaths(output string) []string {
	seen := map[string]bool{}
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "error: ") {
			continue
		}
		rest := strings.TrimPrefix(trimmed, "error: ")
		const suffix = ": does not match index"
		if !strings.HasSuffix(rest, suffix) {
			continue
		}
		c := CleanPath(strings.TrimSuffix(rest, suffix))
		if c != "" && !seen[c] {
			seen[c] = true
			paths = append(paths, c)
		}
	}
	sort.Strings(paths)
	return paths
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
			Hint: "Inspect the fetched changes with git diff " + ShellQuote(qRef) + ", or pull into a branch without --apply.",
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

	hint := "Pull into a branch without --apply and merge with git merge (your working tree was left unchanged)."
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
		} {
			if strings.HasSuffix(rest, suffix) {
				return strings.TrimSuffix(rest, suffix)
			}
		}
	}
	return ""
}
