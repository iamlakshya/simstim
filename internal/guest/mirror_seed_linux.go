//go:build linux

package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// applyMicroVMSeedStage clones and patches any staged git repositories packed
// onto the microvm session disk (when the host lacked git) using the guest
// image's git as the unprivileged agent user (uid 1000), then removes the
// staging directory so subsequent restarts keep the workspace untouched.
func applyMicroVMSeedStage(sessionMount, workspaceGuest string) error {
	if sessionMount == "" {
		return nil
	}
	stageSrc := filepath.Join(sessionMount, "seed-stage")
	items, found, err := readGuestSeedPlan(stageSrc)
	if err != nil || !found {
		return err
	}
	if len(items) == 0 {
		_ = os.RemoveAll(stageSrc)
		return nil
	}

	// Expose seed-stage transiently at /run/<brand>/seed-stage owned by agent
	// so git can run unprivileged (uid 1000) without exposing sessionMount.
	chownPathForAgent(stageSrc, "")
	runBase := filepath.Join("/run", brand.Name)
	if err := chownMicroVMDir(runBase, 0, 0, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", runBase, err)
	}
	runStage := filepath.Join(runBase, "seed-stage")
	if err := chownMicroVMDir(runStage, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", runStage, err)
	}
	if err := unix.Mount(stageSrc, runStage, "", unix.MS_BIND, ""); err != nil {
		_ = os.RemoveAll(runStage)
		return fmt.Errorf("bind seed-stage to %s: %w", runStage, err)
	}
	defer func() {
		_ = unix.Unmount(runStage, 0)
		_ = os.RemoveAll(runStage)
	}()

	for _, item := range items {
		if err := applyOneGuestSeed(context.Background(), runStage, workspaceGuest, item, true); err != nil {
			return err
		}
	}
	_ = unix.Unmount(runStage, 0)
	_ = os.RemoveAll(runStage)
	_ = os.RemoveAll(stageSrc)
	return nil
}

// applySandboxedSeedStage clones and patches any staged git repositories
// mounted read-only at stageDir inside a process or gVisor wall using the
// session image's git as the already-unprivileged uid 1000 wall-init process
// under Landlock and seccomp (decision 0061). Host cleanup removes stageDir
// once start completes; existing .git folders are skipped for idempotency.
func applySandboxedSeedStage(ctx context.Context, stageDir, workspaceGuest string) error {
	if stageDir == "" {
		return nil
	}
	items, found, err := readGuestSeedPlan(stageDir)
	if err != nil || !found || len(items) == 0 {
		return err
	}
	for _, item := range items {
		destDir, err := resolveGuestSeedDest(workspaceGuest, item, false)
		if err != nil {
			return err
		}
		if _, serr := os.Stat(filepath.Join(destDir, ".git")); serr == nil {
			continue
		}
		if err := applyOneGuestSeed(ctx, stageDir, workspaceGuest, item, false); err != nil {
			return err
		}
	}
	return nil
}

func readGuestSeedPlan(stageSrc string) ([]api.GuestSeedItem, bool, error) {
	root, err := os.OpenRoot(stageSrc)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open guest seed stage: %w", err)
	}
	defer root.Close()
	rawPlan, err := root.ReadFile("plan.json")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read guest seed plan: %w", err)
	}
	var items []api.GuestSeedItem
	if err := json.Unmarshal(rawPlan, &items); err != nil {
		return nil, false, fmt.Errorf("decode guest seed plan: %w", err)
	}
	return items, true, nil
}

func applyOneGuestSeed(ctx context.Context, stageDir, workspaceGuest string, item api.GuestSeedItem, dropPrivs bool) error {
	destDir, err := resolveGuestSeedDest(workspaceGuest, item, dropPrivs)
	if err != nil {
		return err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return fmt.Errorf("open seed stage: %w", err)
	}
	defer stageRoot.Close()

	if err := checkoutGuestSeedBundle(ctx, stageDir, destDir, item, dropPrivs); err != nil {
		return err
	}
	if err := configureGuestSeedRepo(ctx, destDir, item, dropPrivs); err != nil {
		return err
	}
	if err := applyGuestSeedPatch(ctx, stageRoot, stageDir, destDir, item.PatchRel, dropPrivs); err != nil {
		return err
	}
	if item.UntrackedRel != "" {
		if err := copyGuestUntracked(stageRoot, item.UntrackedRel, destDir, dropPrivs); err != nil {
			return err
		}
	}
	if item.CwdRel != "" {
		if err := ensureGuestSeedSubdir(destDir, item.CwdRel, dropPrivs); err != nil {
			return err
		}
	}
	return nil
}

func resolveGuestSeedDest(workspaceGuest string, item api.GuestSeedItem, dropPrivs bool) (string, error) {
	if item.DestGuest != "" {
		if !strings.HasPrefix(item.DestGuest, "/") || strings.ContainsRune(item.DestGuest, '\\') || strings.ContainsRune(item.DestGuest, 0) {
			return "", fmt.Errorf("invalid guest seed dest %q", item.DestGuest)
		}
		for _, seg := range strings.Split(item.DestGuest, "/") {
			if seg == ".." {
				return "", fmt.Errorf("invalid guest seed dest %q", item.DestGuest)
			}
		}
		clean := path.Clean(item.DestGuest)
		if clean == "/" {
			return "", fmt.Errorf("invalid guest seed dest %q", item.DestGuest)
		}
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return "", fmt.Errorf("create seed destination %s: %w", clean, err)
		}
		if dropPrivs {
			chownFileForAgent(clean)
		}
		return clean, nil
	}
	destRel := item.DestRel
	if destRel == "" {
		return workspaceGuest, nil
	}
	if strings.Contains(destRel, "/") || destRel == "." || destRel == ".." {
		return "", fmt.Errorf("invalid guest seed dest %q", destRel)
	}
	destDir := filepath.Join(workspaceGuest, destRel)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", fmt.Errorf("create seed destination %s: %w", destDir, err)
	}
	if dropPrivs {
		chownFileForAgent(destDir)
	}
	return destDir, nil
}

func checkoutGuestSeedBundle(ctx context.Context, stageDir, destDir string, item api.GuestSeedItem, dropPrivs bool) error {
	bundlePath, err := cleanGuestStagePath(stageDir, item.BundleRel)
	if err != nil {
		return err
	}
	if err := runGuestSeedGit(ctx, destDir, dropPrivs, "init", "--quiet"); err != nil {
		return err
	}
	if item.Detached {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, "fetch", "--quiet", "--", bundlePath, "HEAD"); err != nil {
			return err
		}
		return runGuestSeedGit(ctx, destDir, dropPrivs, "checkout", "--quiet", "--detach", "FETCH_HEAD")
	}
	if err := runGuestSeedGit(ctx, destDir, dropPrivs, "fetch", "--quiet", "--", bundlePath, "refs/heads/"+item.Branch); err != nil {
		return err
	}
	return runGuestSeedGit(ctx, destDir, dropPrivs, "checkout", "--quiet", "-f", "-B", item.Branch, "FETCH_HEAD")
}

func configureGuestSeedRepo(ctx context.Context, destDir string, item api.GuestSeedItem, dropPrivs bool) error {
	if item.Origin != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, "remote", "add", "--", "origin", item.Origin); err != nil {
			return err
		}
	}
	if item.UserName != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, "config", "--", "user.name", item.UserName); err != nil {
			return err
		}
	}
	if item.UserEmail != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, "config", "--", "user.email", item.UserEmail); err != nil {
			return err
		}
	}
	return nil
}

func applyGuestSeedPatch(ctx context.Context, stageRoot *os.Root, stageDir, destDir, patchRel string, dropPrivs bool) error {
	if patchRel == "" {
		return nil
	}
	patchPath, cleanRel, err := cleanGuestStageRel(stageDir, patchRel)
	if err != nil {
		return err
	}
	st, err := stageRoot.Stat(cleanRel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat guest seed patch %s: %w", cleanRel, err)
	}
	if st.Size() == 0 {
		return nil
	}
	return runGuestSeedGit(ctx, destDir, dropPrivs, "apply", "--whitespace=nowarn", "--", patchPath)
}

func cleanGuestStagePath(stageDir, rel string) (string, error) {
	full, _, err := cleanGuestStageRel(stageDir, rel)
	return full, err
}

func cleanGuestStageRel(stageDir, rel string) (full, clean string, err error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return "", "", fmt.Errorf("invalid guest stage path %q", rel)
	}
	clean = path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", "", fmt.Errorf("invalid guest stage path %q", rel)
	}
	return filepath.Join(stageDir, filepath.FromSlash(clean)), clean, nil
}

func findGuestGit() (string, error) {
	for _, p := range []string{"/usr/bin/git", "/usr/local/bin/git", "/bin/git"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	p, err := exec.LookPath("git")
	if err != nil {
		return "", fmt.Errorf("look up git: %w", err)
	}
	return p, nil
}

func runGuestSeedGit(ctx context.Context, dir string, dropPrivs bool, args ...string) error {
	gitBin, err := findGuestGit()
	if err != nil {
		return fmt.Errorf("find git inside guest image: %w", err)
	}
	gctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	full := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "safe.directory=*"}, args...)
	cmd := exec.CommandContext(gctx, gitBin, full...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=/tmp",
		"LANG=C.UTF-8",
	}
	if dropPrivs {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    GuestAgentUID,
				Gid:    GuestAgentGID,
				Groups: []uint32{GuestAgentGID},
			},
		}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("guest git %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func copyGuestUntracked(stageRoot *os.Root, stageRel, destDir string, dropPrivs bool) error {
	clean := path.Clean(stageRel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("invalid untracked stage path %q", stageRel)
	}
	dstRoot, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open seed dest %s: %w", destDir, err)
	}
	defer dstRoot.Close()
	if err := copyGuestTree(stageRoot, clean, dstRoot, ""); err != nil {
		return err
	}
	if dropPrivs {
		chownPathForAgent(destDir, "")
	}
	return nil
}

func copyGuestTree(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string) error {
	entries, err := fs.ReadDir(srcRoot.FS(), srcRel)
	if err != nil {
		return fmt.Errorf("read staged untracked %s: %w", srcRel, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.EqualFold(name, ".git") {
			continue
		}
		childSrc := srcRel + "/" + name
		childDst := name
		if dstRel != "" {
			childDst = dstRel + "/" + name
		}
		fi, err := srcRoot.Lstat(childSrc)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if fi.IsDir() {
			if err := dstRoot.MkdirAll(childDst, 0o700); err != nil {
				return fmt.Errorf("mkdir %s: %w", childDst, err)
			}
			if err := copyGuestTree(srcRoot, childSrc, dstRoot, childDst); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if err := copyGuestFile(srcRoot, childSrc, dstRoot, childDst, fi.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func copyGuestFile(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, perm fs.FileMode) error {
	if perm == 0 {
		perm = 0o600
	}
	in, err := srcRoot.Open(srcRel)
	if err != nil {
		return fmt.Errorf("open staged %s: %w", srcRel, err)
	}
	defer in.Close()
	if parent := path.Dir(dstRel); parent != "." {
		if err := dstRoot.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", parent, err)
		}
	}
	out, err := dstRoot.OpenFile(dstRel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("create %s: %w", dstRel, err)
	}
	_, cerr := io.Copy(out, in)
	closeErr := out.Close()
	if cerr != nil {
		return fmt.Errorf("write %s: %w", dstRel, cerr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", dstRel, closeErr)
	}
	return nil
}

func ensureGuestSeedSubdir(destDir, cwdRel string, dropPrivs bool) error {
	clean := path.Clean(cwdRel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return nil
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open seed dest: %w", err)
	}
	defer root.Close()
	if err := root.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create seed subdir %s: %w", clean, err)
	}
	if dropPrivs {
		chownPathForAgent(filepath.Join(destDir, filepath.FromSlash(clean)), "")
	}
	return nil
}
