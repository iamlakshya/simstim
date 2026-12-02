//go:build linux

package guest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// seedChownRootDirHook and seedChownPathHook are test hooks allowing non-root
// unit tests to observe which newly created seed directories are chowned to
// the guest agent account.
var (
	seedChownRootDirHook = defaultChownSeedRootDir
	seedChownPathHook    = chownFileForAgent
)

func seedCompleteMarkerName() string { return brand.Name + "-seed-complete" }

func seedCompleteMarkerPath(destDir string) string {
	return filepath.Join(destDir, ".git", seedCompleteMarkerName())
}

func defaultChownSeedRootDir(root *os.Root, rel string) error {
	if currentEUID() != 0 {
		return nil
	}
	f, err := root.Open(rel)
	if err != nil {
		return fmt.Errorf("open seed subdir %s for chown: %w", rel, err)
	}
	err = f.Chown(GuestAgentUID, GuestAgentGID)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("chown seed subdir %s: %w", rel, err)
	}
	return nil
}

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
		if err := applyOneGuestSeed(context.Background(), runStage, workspaceGuest, item, true, nil); err != nil {
			return err
		}
	}
	_ = unix.Unmount(runStage, 0)
	_ = os.RemoveAll(runStage)
	_ = os.RemoveAll(stageSrc)
	return nil
}

// applySandboxedSeedStageWith clones and patches any staged git repositories
// mounted read-only at stageDir inside a process or gVisor wall using the
// session image's git as the already-unprivileged uid 1000 wall-init process
// under Landlock and seccomp (decision 0061). Host cleanup removes stageDir
// once start completes; completed seeds are marked inside .git so a failed
// attempt is retried cleanly rather than skipped.
func applySandboxedSeedStageWith(ctx context.Context, stageDir, workspaceGuest string, startManaged managedCmdStarter) error {
	if stageDir == "" {
		return nil
	}
	items, found, err := readGuestSeedPlan(stageDir)
	if err != nil || !found || len(items) == 0 {
		return err
	}
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("seed workspace: %w", err)
		}
		destDir, err := resolveGuestSeedDest(workspaceGuest, item, false)
		if err != nil {
			return err
		}
		if _, serr := os.Stat(seedCompleteMarkerPath(destDir)); serr == nil {
			continue
		}
		if _, gerr := os.Stat(filepath.Join(destDir, ".git")); gerr == nil {
			if rerr := cleanDirContents(destDir); rerr != nil {
				return fmt.Errorf("clean incomplete seed repo %s: %w", destDir, rerr)
			}
		}
		if err := applyOneGuestSeed(ctx, stageDir, workspaceGuest, item, false, startManaged); err != nil {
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

func applyOneGuestSeed(ctx context.Context, stageDir, workspaceGuest string, item api.GuestSeedItem, dropPrivs bool, startManaged managedCmdStarter) error {
	destDir, err := resolveGuestSeedDest(workspaceGuest, item, dropPrivs)
	if err != nil {
		return err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return fmt.Errorf("open seed stage: %w", err)
	}
	defer stageRoot.Close()

	if err := checkoutGuestSeedBundle(ctx, stageDir, destDir, item, dropPrivs, startManaged); err != nil {
		return err
	}
	if err := configureGuestSeedRepo(ctx, destDir, item, dropPrivs, startManaged); err != nil {
		return err
	}
	if err := applyGuestSeedPatch(ctx, stageRoot, stageDir, destDir, item.PatchRel, dropPrivs, startManaged); err != nil {
		return err
	}
	if item.UntrackedRel != "" {
		if err := copyGuestUntracked(ctx, stageRoot, item.UntrackedRel, destDir, dropPrivs); err != nil {
			return err
		}
	}
	if item.CwdRel != "" {
		if err := ensureGuestSeedSubdir(destDir, item.CwdRel, dropPrivs); err != nil {
			return err
		}
	}
	return markGuestSeedComplete(destDir, dropPrivs)
}

func markGuestSeedComplete(destDir string, dropPrivs bool) error {
	gitDir := filepath.Join(destDir, ".git")
	gitRoot, err := os.OpenRoot(gitDir)
	if err != nil {
		return fmt.Errorf("open seeded git dir %s: %w", gitDir, err)
	}
	defer gitRoot.Close()
	if err := writeAtomicRootFile(gitRoot, seedCompleteMarkerName(), []byte("ok\n"), 0o600); err != nil {
		return fmt.Errorf("write seed completion marker: %w", err)
	}
	if dropPrivs {
		seedChownPathHook(seedCompleteMarkerPath(destDir))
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
		if err := mkdirAllNewForAgent(clean, 0o700, dropPrivs); err != nil {
			return "", fmt.Errorf("create seed destination %s: %w", clean, err)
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
	if err := mkdirAllNewForAgent(destDir, 0o700, dropPrivs); err != nil {
		return "", fmt.Errorf("create seed destination %s: %w", destDir, err)
	}
	return destDir, nil
}

func checkoutGuestSeedBundle(ctx context.Context, stageDir, destDir string, item api.GuestSeedItem, dropPrivs bool, startManaged managedCmdStarter) error {
	bundlePath, err := cleanGuestStagePath(stageDir, item.BundleRel)
	if err != nil {
		return err
	}
	if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "init", "--quiet"); err != nil {
		return err
	}
	if item.Detached {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "fetch", "--quiet", "--", bundlePath, "HEAD"); err != nil {
			return err
		}
		return runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "checkout", "--quiet", "-f", "--detach", "FETCH_HEAD")
	}
	if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "fetch", "--quiet", "--", bundlePath, "refs/heads/"+item.Branch); err != nil {
		return err
	}
	return runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "checkout", "--quiet", "-f", "-B", item.Branch, "FETCH_HEAD")
}

func configureGuestSeedRepo(ctx context.Context, destDir string, item api.GuestSeedItem, dropPrivs bool, startManaged managedCmdStarter) error {
	if item.Origin != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "remote", "add", "--", "origin", item.Origin); err != nil {
			return err
		}
	}
	if item.UserName != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "config", "--", "user.name", item.UserName); err != nil {
			return err
		}
	}
	if item.UserEmail != "" {
		if err := runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "config", "--", "user.email", item.UserEmail); err != nil {
			return err
		}
	}
	return nil
}

func applyGuestSeedPatch(ctx context.Context, stageRoot *os.Root, stageDir, destDir, patchRel string, dropPrivs bool, startManaged managedCmdStarter) error {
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
	return runGuestSeedGit(ctx, destDir, dropPrivs, startManaged, "apply", "--whitespace=nowarn", "--", patchPath)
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

func runGuestSeedGit(ctx context.Context, dir string, dropPrivs bool, startManaged managedCmdStarter, args ...string) error {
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
	cmd.WaitDelay = 2 * time.Second
	attr := &syscall.SysProcAttr{Setpgid: true}
	if dropPrivs {
		attr.Credential = &syscall.Credential{
			Uid:    GuestAgentUID,
			Gid:    GuestAgentGID,
			Groups: []uint32{GuestAgentGID},
		}
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if kerr := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); kerr != nil && !errors.Is(kerr, syscall.ESRCH) {
			return fmt.Errorf("kill guest seed git group %d: %w", cmd.Process.Pid, kerr)
		}
		return nil
	}
	stderr := &cappedDiscardWriter{limit: maxManagedGitStderrBytes}
	cmd.Stderr = stderr
	if startManaged != nil {
		release, serr := startManaged(cmd)
		if serr != nil {
			return fmt.Errorf("guest git %s: %w", strings.Join(args, " "), serr)
		}
		err = cmd.Wait()
		release()
	} else {
		err = cmd.Run()
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("guest git %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}
