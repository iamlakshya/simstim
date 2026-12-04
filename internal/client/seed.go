package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// DefaultSeedMaxBytes caps one laptop git bundle created by --seed
// (512 MiB, spec 17.4).
const (
	DefaultSeedMaxBytes int64 = 512 << 20
	maxSeedGitStdout    int64 = 32 << 20
	maxSeedGitStderr          = 64 << 10
)

// PreparedSeed holds one temporary git bundle ready to upload over SFTP.
type PreparedSeed struct {
	Name         string
	Top          string
	Branch       string
	Origin       string
	UserName     string
	UserEmail    string
	BundlePath   string
	Size         int64
	Untracked    []string
	SandboxFile  *api.RepoSandboxFile
	SetupScripts *api.RepoSetupScripts
}

// PreparedSeeds holds temporary bundles for one `new --seed` invocation.
type PreparedSeeds struct {
	dir   string
	Items []PreparedSeed
}

// Cleanup removes all temporary files created by PrepareSeeds.
func (p *PreparedSeeds) Cleanup() {
	if p != nil && p.dir != "" {
		_ = os.RemoveAll(p.dir)
	}
}

// PrepareSeeds bundles one or more laptop git repositories for `new --seed`
// (and optional `--seed-dirty`) without modifying laptop refs or index and
// without running repository clean/process filters (spec 17.4).
func PrepareSeeds(ctx context.Context, dirs []string, explicitHostDir string, dirty bool, maxBytes int64, progress SeedProgressFunc) (*PreparedSeeds, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultSeedMaxBytes
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, &UserError{
			Msg:  "git is not installed on this laptop",
			Hint: "Install git, then run the command again.",
			Code: "no_git",
		}
	}
	tmpDir, err := os.MkdirTemp("", brand.Name+"-seed-*")
	if err != nil {
		return nil, fmt.Errorf("create seed temp folder: %w", err)
	}
	res := &PreparedSeeds{dir: tmpDir}
	ok := false
	defer func() {
		if !ok {
			res.Cleanup()
		}
	}()

	seenNames := map[string]string{}
	if explicitHostDir != "" && explicitHostDir != "~" {
		base := filepath.Base(strings.TrimRight(explicitHostDir, "/"))
		if base != "" && base != "." && base != "/" {
			seenNames[base] = explicitHostDir
		}
	}
	for i, rawDir := range dirs {
		item, err := prepareOneSeed(ctx, rawDir, i, tmpDir, dirty, maxBytes, progress, seenNames)
		if err != nil {
			return nil, err
		}
		res.Items = append(res.Items, item)
	}
	ok = true
	return res, nil
}

func prepareOneSeed(ctx context.Context, rawDir string, idx int, tmpDir string, dirty bool, maxBytes int64, progress SeedProgressFunc, seenNames map[string]string) (PreparedSeed, error) {
	abs, err := filepath.Abs(rawDir)
	if err != nil {
		return PreparedSeed{}, fmt.Errorf("resolve %s: %w", rawDir, err)
	}
	top, err := seedGitOut(ctx, abs, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		if ctx.Err() != nil {
			return PreparedSeed{}, stoppedBefore("prepare seed repository", ctx.Err())
		}
		return PreparedSeed{}, &UserError{
			Msg:  CleanPath(rawDir) + " is not inside a git repository",
			Hint: "Pass a git repository folder to --seed.",
			Code: "not_a_repo",
		}
	}
	top = strings.TrimSpace(top)
	name := filepath.Base(top)
	if prev, dup := seenNames[name]; dup {
		return PreparedSeed{}, &UserError{
			Msg:  fmt.Sprintf("two folders share the base name %q: %s and %s", name, CleanPath(prev), CleanPath(top)),
			Hint: "Seed repositories with distinct folder names, or omit --dir.",
			Code: "seed_conflict",
			Kind: KindUsage,
		}
	}
	seenNames[name] = top

	sandboxFile, err := readLaptopSandboxFile(top, top)
	if err != nil {
		return PreparedSeed{}, err
	}

	branch, err := seedGitOut(ctx, top, nil, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil || strings.TrimSpace(branch) == "" {
		if ctx.Err() != nil {
			return PreparedSeed{}, stoppedBefore("prepare seed repository", ctx.Err())
		}
		return PreparedSeed{}, &UserError{
			Msg:  CleanPath(top) + " has no branch checked out (a detached HEAD)",
			Hint: "Check out a branch in the repository, then run --seed again.",
			Code: "detached_head",
		}
	}
	branch = strings.TrimSpace(branch)
	if _, err := seedGitOut(ctx, top, nil, "rev-parse", "--verify", "refs/heads/"+branch); err != nil {
		if ctx.Err() != nil {
			return PreparedSeed{}, stoppedBefore("prepare seed repository", ctx.Err())
		}
		return PreparedSeed{}, &UserError{
			Msg:  fmt.Sprintf("branch %s in %s has no commits yet", CleanLine(branch), CleanPath(top)),
			Hint: "Make an initial commit before seeding the repository.",
			Code: "seed_failed",
		}
	}

	var setupScripts *api.RepoSetupScripts
	if dirty {
		setupScripts = sandbox.InspectSetupScriptsContext(ctx, top, top)
	} else {
		setupScripts = inspectGitHeadSetupScripts(ctx, top)
	}

	origin, _ := seedGitOut(ctx, top, nil, "remote", "get-url", "origin")
	userName, _ := seedGitOut(ctx, top, nil, "config", "user.name")
	userEmail, _ := seedGitOut(ctx, top, nil, "config", "user.email")

	bundlePath := filepath.Join(tmpDir, fmt.Sprintf("seed-%d.bundle", idx))
	var (
		untracked  []string
		bundleSize int64
	)
	if dirty {
		untracked, bundleSize, err = buildDirtySeedBundle(ctx, top, branch, strings.TrimSpace(userName), strings.TrimSpace(userEmail), tmpDir, idx, bundlePath, maxBytes, name, progress)
		if err != nil {
			return PreparedSeed{}, err
		}
	} else {
		bundleSize, err = createBoundedGitBundle(ctx, top, top, "refs/heads/"+branch, bundlePath, maxBytes, name)
		if err != nil {
			return PreparedSeed{}, err
		}
	}
	return PreparedSeed{
		Name:         name,
		Top:          top,
		Branch:       branch,
		Origin:       strings.TrimSpace(origin),
		UserName:     strings.TrimSpace(userName),
		UserEmail:    strings.TrimSpace(userEmail),
		BundlePath:   bundlePath,
		Size:         bundleSize,
		Untracked:    untracked,
		SandboxFile:  sandboxFile,
		SetupScripts: setupScripts,
	}, nil
}

// UploadSeedBundles uploads every prepared bundle into the session's staging
// directory over P1.6's pkg/sftp connection.
func UploadSeedBundles(sc *sftp.Client, seeds *PreparedSeeds) ([]api.SeedRepoSpec, error) {
	if seeds == nil || len(seeds.Items) == 0 {
		return nil, nil
	}
	if err := sc.MkdirAll("seeds"); err != nil {
		return nil, fmt.Errorf("create seeds staging folder: %w", err)
	}
	out := make([]api.SeedRepoSpec, 0, len(seeds.Items))
	for i, item := range seeds.Items {
		rel := path.Join("seeds", strconv.Itoa(i)+".bundle")
		in, err := os.Open(item.BundlePath)
		if err != nil {
			return nil, fmt.Errorf("open seed bundle %s: %w", item.Name, err)
		}
		f, err := sc.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			_ = in.Close()
			return nil, fmt.Errorf("create staged bundle %s: %w", rel, err)
		}
		_, copyErr := io.Copy(f, in)
		closeErr := f.Close()
		_ = in.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("upload seed bundle %s: %w", item.Name, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("finish seed bundle %s: %w", item.Name, closeErr)
		}
		out = append(out, api.SeedRepoSpec{
			Name:      item.Name,
			Branch:    item.Branch,
			Origin:    item.Origin,
			UserName:  item.UserName,
			UserEmail: item.UserEmail,
			BundleRel: rel,
		})
	}
	return out, nil
}

// createBoundedGitBundle streams `git bundle create -q - <ref>` into bundlePath
// while enforcing maxBytes on the fly so oversized repositories abort instead
// of filling local temp storage before checking size.
func createBoundedGitBundle(ctx context.Context, gitDir, displayDir, ref, bundlePath string, maxBytes int64, repoName string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := seedGitCmd(bctx, gitDir, nil, "bundle", "create", "-q", "-", ref)
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, fmt.Errorf("open git bundle stream: %w", err)
	}
	errb := &tailCapBuffer{limit: maxSeedGitStderr}
	cmd.Stderr = errb
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, &UserError{
			Msg:  fmt.Sprintf("could not bundle %s: %v", CleanPath(displayDir), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	f, err := os.OpenFile(bundlePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		return 0, fmt.Errorf("create seed bundle: %w", err)
	}
	n, copyErr := io.Copy(f, io.LimitReader(stdout, maxBytes+1))
	if n > maxBytes {
		cancel()
		_ = stdout.Close()
		_ = f.Close()
		_ = os.Remove(bundlePath)
		_ = cmd.Wait()
		return 0, &UserError{
			Msg:  fmt.Sprintf("seed bundle for %s exceeds the %s limit", repoName, formatCopySize(maxBytes)),
			Hint: "Clone the repository directly on the host, or raise [sandbox] seed_max in config.toml.",
			Code: "seed_too_big",
			Kind: KindRefused,
		}
	}
	if copyErr != nil {
		cancel()
		_ = stdout.Close()
	}
	closeErr := f.Close()
	waitErr := cmd.Wait()
	if copyErr != nil || closeErr != nil || waitErr != nil {
		_ = os.Remove(bundlePath)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if copyErr != nil {
			return 0, fmt.Errorf("write seed bundle: %w", copyErr)
		}
		if waitErr != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = waitErr.Error()
			}
			return 0, &UserError{
				Msg:  fmt.Sprintf("could not bundle %s: %v", CleanPath(displayDir), CleanLine(msg)),
				Hint: "Check the repository with git status and try again.",
				Code: "seed_failed",
			}
		}
		return 0, fmt.Errorf("close seed bundle: %w", closeErr)
	}
	return n, nil
}

func seedGitCmd(ctx context.Context, dir string, extraEnv []string, args ...string) *exec.Cmd {
	full := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	cmd.WaitDelay = time.Second
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd
}

func seedGitOut(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	b, err := seedGitBytes(ctx, dir, extraEnv, args...)
	return string(b), err
}

func seedGitBytes(ctx context.Context, dir string, extraEnv []string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := seedGitCmd(cctx, dir, extraEnv, args...)
	out, stderr, overflow, err := runBoundedCmdOutput(cctx, cancel, cmd, maxSeedGitStdout)
	if overflow {
		return nil, fmt.Errorf("git output exceeded %s limit", formatCopySize(maxSeedGitStdout))
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func seedGitStdin(ctx context.Context, dir string, extraEnv []string, stdin []byte, args ...string) error {
	cmd := seedGitCmd(ctx, dir, extraEnv, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	errBuf := &tailCapBuffer{limit: maxSeedGitStderr}
	cmd.Stderr = errBuf
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}
