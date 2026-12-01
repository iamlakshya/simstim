package review

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	maxGitStderrBytes  = 64 << 10
	maxGitMetaBytes    = 64 << 10
	maxGitListBytes    = 16 << 20
	maxDiffStreamBytes = 16 << 20
	maxAddedLineBytes  = 2 * MaxScanSize
	lsTreeChunkSize    = 256
)

var (
	// Test hooks for large .gitmodules CR scan bounds.
	maxGitmodulesScanBytes int64 = 16 << 20
	gitmodulesScanTimeout        = 30 * time.Second

	errGitmodulesTooLarge = errors.New("gitmodules blob exceeded carriage-return scan limit")
)

// MachineDiffFlags returns the Git flags used to produce stable,
// machine-readable diffs without colour escapes, external diff drivers, or
// textconv filters.
func MachineDiffFlags() []string {
	return []string{"--no-textconv", "--no-ext-diff", "--no-color"}
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int64
	overflow bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - int64(l.buf.Len())
	if rem <= 0 {
		l.overflow = true
		return len(p), nil
	}
	if int64(len(p)) > rem {
		l.overflow = true
		l.buf.Write(p[:rem])
		return len(p), nil
	}
	l.buf.Write(p)
	return len(p), nil
}

func (l *limitedBuffer) String() string { return l.buf.String() }

func gitSafeCmd(ctx context.Context, repoDir string, args ...string) (*exec.Cmd, *limitedBuffer) {
	full := make([]string, 0, 9+len(args))
	full = append(full,
		"-C", repoDir,
		"--literal-pathspecs",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotePath=false",
	)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	stderr := &limitedBuffer{limit: maxGitStderrBytes}
	cmd.Stderr = stderr
	return cmd, stderr
}

func gitSubcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" || args[i] == "-C" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		return args[i]
	}
	return "git"
}

func stopGitProcess(cmd *exec.Cmd, stdout io.Closer) {
	if stdout != nil {
		_ = stdout.Close()
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
}

func gitRunError(ctx context.Context, subcmd string, stderr *limitedBuffer, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("git %s: %w", subcmd, ctx.Err())
	}
	msg := strings.TrimSpace(stderr.String())
	if msg == "" {
		msg = err.Error()
	}
	return fmt.Errorf("git %s: %s", subcmd, msg)
}

func gitSafeRun(ctx context.Context, repoDir string, limit int64, args ...string) ([]byte, error) {
	cmd, stderr := gitSafeCmd(ctx, repoDir, args...)
	subcmd := gitSubcommand(args)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open git %s stdout: %w", subcmd, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git %s: %w", subcmd, err)
	}
	out, rerr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if rerr != nil {
		stopGitProcess(cmd, stdout)
		return nil, fmt.Errorf("read git %s output: %w", subcmd, rerr)
	}
	if int64(len(out)) > limit {
		stopGitProcess(cmd, stdout)
		return nil, fmt.Errorf("git %s output exceeded %d bytes", subcmd, limit)
	}
	if err := cmd.Wait(); err != nil {
		return nil, gitRunError(ctx, subcmd, stderr, err)
	}
	return out, nil
}

// resolveRepoRoot returns the repository root for repoDir so root-relative
// paths emitted by diff-tree resolve consistently in ls-tree, cat-file and diff
// even when repoDir is a subdirectory of the working tree.
func resolveRepoRoot(ctx context.Context, repoDir string) (string, error) {
	out, err := gitSafeRun(ctx, repoDir, maxGitMetaBytes, "rev-parse", "--show-toplevel")
	if err == nil {
		if root := strings.TrimSpace(string(out)); root != "" {
			return root, nil
		}
	}
	bare, bareErr := gitSafeRun(ctx, repoDir, maxGitMetaBytes, "rev-parse", "--is-bare-repository")
	if bareErr == nil && strings.TrimSpace(string(bare)) == "true" {
		return repoDir, nil
	}
	return "", fmt.Errorf("resolve repository root: %w", err)
}

type blobInfo struct {
	size   int64
	isBlob bool
}

func gitBlobSizes(ctx context.Context, repoRoot, ref string, paths []string) (map[string]blobInfo, error) {
	info := make(map[string]blobInfo, len(paths))
	if len(paths) == 0 {
		return info, nil
	}
	for start := 0; start < len(paths); start += lsTreeChunkSize {
		end := min(start+lsTreeChunkSize, len(paths))
		args := make([]string, 0, 4+end-start)
		args = append(args, "ls-tree", "-l", "-z", ref, "--")
		args = append(args, paths[start:end]...)
		out, err := gitSafeRun(ctx, repoRoot, maxGitListBytes, args...)
		if err != nil {
			return nil, fmt.Errorf("inspect tree %s: %w", ref, err)
		}
		for _, rec := range bytes.Split(out, []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			head, filePath, ok := bytes.Cut(rec, []byte{'\t'})
			if !ok {
				continue
			}
			parts := strings.Fields(string(head))
			if len(parts) < 4 || parts[1] != "blob" || parts[3] == "-" {
				continue
			}
			n, err := strconv.ParseInt(parts[3], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse size of %s: %w", string(filePath), err)
			}
			info[string(filePath)] = blobInfo{size: n, isBlob: true}
		}
	}
	return info, nil
}

func resolveEmptyTreeHash(ctx context.Context, repoRoot, headRef string) (string, error) {
	if isHexOID(headRef) {
		return EmptyTreeHash(headRef), nil
	}
	out, err := gitSafeRun(ctx, repoRoot, maxGitMetaBytes, "rev-parse", "--verify", headRef)
	if err != nil {
		return "", fmt.Errorf("resolve head ref %s: %w", headRef, err)
	}
	return EmptyTreeHash(strings.TrimSpace(string(out))), nil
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

func gitBlobContainsCR(ctx context.Context, repoRoot, ref, filePath string) (bool, error) {
	scanCtx, cancel := context.WithTimeout(ctx, gitmodulesScanTimeout)
	defer cancel()
	cmd, stderr := gitSafeCmd(scanCtx, repoRoot, "cat-file", "blob", ref+":"+filePath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false, fmt.Errorf("open git cat-file stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return false, fmt.Errorf("start git cat-file: %w", err)
	}
	limit := maxGitmodulesScanBytes
	var total int64
	buf := make([]byte, 32<<10)
	for {
		n, rerr := stdout.Read(buf)
		if n > 0 {
			if bytes.IndexByte(buf[:n], '\r') >= 0 {
				stopGitProcess(cmd, stdout)
				return true, nil
			}
			total += int64(n)
			if total > limit {
				stopGitProcess(cmd, stdout)
				return false, fmt.Errorf("%w (%d bytes)", errGitmodulesTooLarge, limit)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			stopGitProcess(cmd, stdout)
			return false, fmt.Errorf("read git cat-file output: %w", rerr)
		}
	}
	if err := cmd.Wait(); err != nil {
		return false, gitRunError(scanCtx, "cat-file", stderr, err)
	}
	return false, nil
}

// gitAddedLines streams the unified diff between baseRef and headRef for
// filePath and returns only the added lines inside diff hunks. Deleted
// preimage lines are discarded while streaming so memory stays bounded.
func gitAddedLines(ctx context.Context, repoRoot, baseRef, headRef, filePath string) ([]byte, error) {
	diffFlags := MachineDiffFlags()
	args := make([]string, 0, 13+len(diffFlags))
	args = append(args,
		"-c", "color.ui=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "diff.noprefix=false",
		"diff",
	)
	args = append(args, diffFlags...)
	args = append(args, "--text", "-U0", baseRef, headRef, "--", filePath)
	cmd, stderr := gitSafeCmd(ctx, repoRoot, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open git diff stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git diff: %w", err)
	}
	added, parseErr := parseAddedLinesStream(stdout)
	if parseErr != nil {
		stopGitProcess(cmd, stdout)
		return nil, fmt.Errorf("read git diff output: %w", parseErr)
	}
	if err := cmd.Wait(); err != nil {
		return nil, gitRunError(ctx, "diff", stderr, err)
	}
	return added, nil
}

func parseAddedLinesStream(r io.Reader) ([]byte, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	var added bytes.Buffer
	var totalRead int64
	inHunk := false
	for {
		chunk, err := readDiffChunk(br, &totalRead)
		if err != nil {
			return nil, err
		}
		eof := len(chunk) == 0
		if eof {
			return added.Bytes(), nil
		}
		var keep bool
		inHunk, keep = classifyDiffLine(inHunk, chunk)
		if keep {
			if aerr := appendAddedChunk(&added, chunk[1:]); aerr != nil {
				return nil, aerr
			}
		}
		chunk, reachedEOF, derr := drainDiffLine(br, chunk, &added, &totalRead, keep)
		if derr != nil {
			return nil, derr
		}
		if keep && (len(chunk) == 0 || chunk[len(chunk)-1] != '\n') {
			if aerr := appendAddedChunk(&added, []byte{'\n'}); aerr != nil {
				return nil, aerr
			}
		}
		if reachedEOF {
			return added.Bytes(), nil
		}
	}
}

func readDiffChunk(br *bufio.Reader, totalRead *int64) ([]byte, error) {
	chunk, err := br.ReadSlice('\n')
	*totalRead += int64(len(chunk))
	if *totalRead > maxDiffStreamBytes {
		return nil, fmt.Errorf("diff stream exceeded %d bytes", maxDiffStreamBytes)
	}
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read diff stream: %w", err)
	}
	return chunk, nil
}

func classifyDiffLine(inHunk bool, chunk []byte) (nextInHunk, keep bool) {
	switch {
	case !inHunk:
		return bytes.HasPrefix(chunk, []byte("@@ ")), false
	case len(chunk) > 0 && chunk[0] == '+':
		return true, true
	case len(chunk) > 0 && (chunk[0] == '-' || chunk[0] == ' ' || chunk[0] == '\\'):
		return true, false
	case bytes.HasPrefix(chunk, []byte("@@ ")):
		return true, false
	default:
		return false, false
	}
}

func drainDiffLine(br *bufio.Reader, lastChunk []byte, added *bytes.Buffer, totalRead *int64, keep bool) ([]byte, bool, error) {
	if len(lastChunk) > 0 && lastChunk[len(lastChunk)-1] == '\n' {
		return lastChunk, false, nil
	}
	for {
		chunk, err := br.ReadSlice('\n')
		*totalRead += int64(len(chunk))
		if *totalRead > maxDiffStreamBytes {
			return nil, false, fmt.Errorf("diff stream exceeded %d bytes", maxDiffStreamBytes)
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, io.EOF) {
			return nil, false, fmt.Errorf("read diff continuation: %w", err)
		}
		if keep && len(chunk) > 0 {
			if aerr := appendAddedChunk(added, chunk); aerr != nil {
				return nil, false, aerr
			}
		}
		if errors.Is(err, io.EOF) {
			return chunk, true, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return chunk, false, nil
		}
	}
}

func appendAddedChunk(dst *bytes.Buffer, chunk []byte) error {
	if int64(dst.Len())+int64(len(chunk)) > maxAddedLineBytes {
		return fmt.Errorf("added lines exceeded %d bytes", maxAddedLineBytes)
	}
	dst.Write(chunk)
	return nil
}
