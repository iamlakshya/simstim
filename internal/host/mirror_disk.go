package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func applyDeferredSecrets(m *Manifest, secretNames []string, a api.SessionStartArgs) error {
	if isSandboxedWall(m) || isMicroVM(m) {
		agent, known := agents.Find(m.Agent.Kind)
		if len(secretNames) > 0 {
			bound, exposed, sshKeys, err := resolveProcessSecrets(agent, known, secretNames, a.SecretBinds, a.ExposedSecrets, m.Wall.ClassifierKey, a.SSHKeys...)
			if err != nil {
				return err
			}
			m.Wall.BoundSecrets, m.Wall.ExposedSecrets, m.Wall.SSHKeys = bound, exposed, sshKeys
		} else {
			m.Wall.BoundSecrets, m.Wall.ExposedSecrets, m.Wall.SSHKeys = nil, nil, nil
		}
		m.Wall.SubscriptionAuth = detectSubscriptionAuth(agent, known, m.Wall.BoundSecrets, m.Wall.ExposedSecrets)
		return nil
	}
	if m.Wall != nil && len(a.SSHKeys) > 0 {
		var sshKeys []string
		for _, k := range a.SSHKeys {
			k = strings.TrimSpace(k)
			if k != "" && slices.Contains(secretNames, k) && !slices.Contains(sshKeys, k) {
				sshKeys = append(sshKeys, k)
			}
		}
		sort.Strings(sshKeys)
		m.Wall.SSHKeys = sshKeys
	}
	return nil
}

func applyDeferredWorkspace(m *Manifest, stageDir string, a api.SessionStartArgs) (func(), error) {
	if len(a.Seeds) > 0 && a.WorkspaceCopy != nil {
		return nil, UserError("bad_request", "cannot combine git seeds and a non-git workspace copy", "Update the client.")
	}
	var seedRollback func()
	handedOff := false
	defer func() {
		if !handedOff && seedRollback != nil {
			seedRollback()
		}
	}()
	if isMicroVM(m) {
		if len(a.Seeds) > 0 || a.WorkspaceCopy != nil || a.ConversationCopy != nil {
			if err := seedMicroVMDisk(m, stageDir, a.Seeds, a.WorkspaceCopy, a.ConversationCopy); err != nil {
				return nil, err
			}
		}
	} else {
		if len(a.Seeds) > 0 {
			rb, err := applyStagedSeeds(m, stageDir, a.Seeds)
			if err != nil {
				return nil, err
			}
			seedRollback = rb
		}
		if a.WorkspaceCopy != nil {
			if err := applyMirrorWorkspaceCopy(m, stageDir, a.WorkspaceCopy); err != nil {
				return nil, err
			}
		}
		if a.ConversationCopy != nil {
			if err := applyMirrorConversationCopy(m, stageDir, a.ConversationCopy); err != nil {
				return nil, err
			}
		}
	}
	if len(a.CopyFiles) > 0 {
		if err := applyStagedCopies(m, stageDir, a.CopyFiles); err != nil {
			return nil, err
		}
	}
	handedOff = true
	return seedRollback, nil
}

// ensureMicroVMDiskFromDir can be overridden in unit tests that do not have
// mkfs.ext4 or want to inspect the pre-populated session disk directory.
var ensureMicroVMDiskFromDir = func(ctx context.Context, diskPath string, sizeBytes int64, sourceDir string) error {
	_, err := microvm.EnsureSessionDiskFromDir(ctx, diskPath, sizeBytes, sourceDir, "")
	return err
}

// microVMHostHasGit reports whether the host has a usable git binary for
// host-side microvm disk seeding. Tests may override it to exercise zero-git
// host staging.
var microVMHostHasGit = func() bool { return haveGit() && gitVersionGate(context.Background()) == nil }

func seedMicroVMDisk(m *Manifest, stageDir string, seeds []api.SeedRepoSpec, ws *api.WorkspaceCopySpec, conv *api.ConversationCopySpec) error {
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return err
	}
	diskRoot, err := os.MkdirTemp(paths.SessionDir(m.ID), "disk-seed-*")
	if err != nil {
		return fmt.Errorf("create microvm disk staging folder: %w", err)
	}
	defer os.RemoveAll(diskRoot)

	workDir := filepath.Join(diskRoot, "work")
	if len(seeds) > 0 {
		if err := seedMicroVMRepos(m, stageDir, workDir, seeds); err != nil {
			return err
		}
	} else if ws != nil {
		if err := seedMicroVMWorkspaceCopy(m, stageDir, workDir, ws); err != nil {
			return err
		}
	}
	if conv != nil {
		if err := seedMicroVMConversationCopy(m, stageDir, filepath.Join(diskRoot, "state"), conv); err != nil {
			return err
		}
	}
	diskMax := m.Limits.DiskMax
	if diskMax <= 0 {
		diskMax = microvm.DefaultSessionDiskBytes
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := ensureMicroVMDiskFromDir(ctx, paths.SessionDisk(m.ID), diskMax, diskRoot); err != nil {
		return UserError("seed_failed", err.Error(), "Check host disk space and e2fsprogs (mkfs.ext4), then try again.")
	}
	if m.Wall != nil && m.Wall.OwnAccount {
		if err := ImportSeededSlotDisk(ctx, m.ID); err != nil {
			return UserError("seed_failed", err.Error(), "Check slot launcher permissions and disk space, then try again.")
		}
	}
	return nil
}

func seedMicroVMRepos(m *Manifest, stageDir, workDir string, seeds []api.SeedRepoSpec) error {
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return UserError("seed_failed", "staged seed bundles are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	if !microVMHostHasGit() {
		return stageMicroVMReposForGuest(m, stageRoot, filepath.Dir(workDir), seeds)
	}

	var records []api.SeedRepoRecord
	seenNames := map[string]bool{}
	for _, s := range seeds {
		if err := validateRepoBaseName(s.Name); err != nil {
			return err
		}
		if seenNames[s.Name] {
			return UserError("seed_conflict", fmt.Sprintf("two seeded repositories share the name %q", s.Name),
				"Seed repositories with distinct folder names.")
		}
		seenNames[s.Name] = true
		destDir, guestDir := filepath.Join(workDir, s.Name), path.Join(m.Wall.WorkspaceGuest, s.Name)
		if len(seeds) == 1 {
			destDir, guestDir = workDir, m.Wall.WorkspaceGuest
		}
		head, err := cloneOneStagedSeed(stageRoot, stageDir, s, destDir)
		if err != nil {
			return err
		}
		records = append(records, api.SeedRepoRecord{Name: s.Name, Dir: guestDir, Branch: s.Branch, SeedHead: head})
	}
	if len(seeds) == 1 {
		if err := ensureGuestCwdSubdir(workDir, m); err != nil {
			return err
		}
	}
	recordMicroVMSeeds(m, records)
	return nil
}

// stageMicroVMReposForGuest packs git bundles, uncommitted patches and
// untracked files into diskRoot/seed-stage/ so guest wall-init runs git inside
// the sandbox image when the host has no git installed (decision 0061).
func stageMicroVMReposForGuest(m *Manifest, stageRoot *os.Root, diskRoot string, seeds []api.SeedRepoSpec) error {
	workDir := filepath.Join(diskRoot, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return fmt.Errorf("create microvm work folder: %w", err)
	}
	seedStageDir := filepath.Join(diskRoot, "seed-stage")
	if err := os.MkdirAll(seedStageDir, 0o700); err != nil {
		return fmt.Errorf("create microvm seed-stage folder: %w", err)
	}
	dstRoot, err := os.OpenRoot(seedStageDir)
	if err != nil {
		return fmt.Errorf("open microvm seed-stage folder: %w", err)
	}
	defer dstRoot.Close()

	cwdRel := ""
	if len(seeds) == 1 && m.Wall != nil && m.Wall.WorkspaceGuest != "" && m.Cwd != "" {
		if rel, ok := trimGuestPrefix(path.Clean(m.Cwd), path.Clean(m.Wall.WorkspaceGuest)); ok {
			cwdRel = rel
		}
	}

	var plan []api.GuestSeedItem
	var records []api.SeedRepoRecord
	var budget stageCopyBudget
	seenNames := map[string]bool{}
	for i, s := range seeds {
		if err := validateRepoBaseName(s.Name); err != nil {
			return err
		}
		if seenNames[s.Name] {
			return UserError("seed_conflict", fmt.Sprintf("two seeded repositories share the name %q", s.Name),
				"Seed repositories with distinct folder names.")
		}
		seenNames[s.Name] = true
		item, head, err := copyOneSeedForGuest(stageRoot, dstRoot, i, s, len(seeds) == 1, cwdRel, &budget)
		if err != nil {
			return err
		}
		guestDir := path.Join(m.Wall.WorkspaceGuest, s.Name)
		if len(seeds) == 1 {
			guestDir = m.Wall.WorkspaceGuest
		}
		plan = append(plan, item)
		records = append(records, api.SeedRepoRecord{Name: s.Name, Dir: guestDir, Branch: s.Branch, SeedHead: head})
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		return fmt.Errorf("encode guest seed plan: %w", err)
	}
	if err := dstRoot.WriteFile("plan.json", rawPlan, 0o600); err != nil {
		return fmt.Errorf("write guest seed plan: %w", err)
	}
	recordMicroVMSeeds(m, records)
	return nil
}

func copyBudgetedSeedFile(stageRoot, dstRoot *os.Root, srcRel, dstRel, hintSubject string, fileSize int64, budget *stageCopyBudget) error {
	rem := maxStageCopyBytes - budget.bytes
	if rem < 0 || fileSize > rem {
		return UserError("cp_too_big", fmt.Sprintf("staged seed files exceed the %d-byte limit", maxStageCopyBytes), "Reduce "+hintSubject+" size and try again.")
	}
	n, err := copyFileBetweenRootsBounded(stageRoot, srcRel, dstRoot, dstRel, 0o600, rem)
	if errors.Is(err, errCopyTooBig) {
		return UserError("cp_too_big", fmt.Sprintf("staged seed files exceed the %d-byte limit", maxStageCopyBytes), "Reduce "+hintSubject+" size and try again.")
	}
	if err != nil {
		return err
	}
	budget.bytes += n
	return nil
}

func copyOneSeedForGuest(stageRoot, dstRoot *os.Root, idx int, s api.SeedRepoSpec, single bool, cwdRel string, budget *stageCopyBudget) (api.GuestSeedItem, string, error) {
	bundleSrc, err := cleanStageRel(s.BundleRel)
	if err != nil {
		return api.GuestSeedItem{}, "", err
	}
	st, err := stageRoot.Lstat(bundleSrc)
	if err != nil || !st.Mode().IsRegular() {
		return api.GuestSeedItem{}, "", UserError("seed_failed", fmt.Sprintf("staged bundle %s is missing", s.Name), "Run the command again.")
	}
	head, err := parseGitBundleHeadFromRoot(stageRoot, bundleSrc, s.Branch, s.Detached)
	if err != nil {
		return api.GuestSeedItem{}, "", UserError("seed_failed", err.Error(), "Check that the local repository has commits on its current branch.")
	}
	bundleDst := strconv.Itoa(idx) + ".bundle"
	if err := copyBudgetedSeedFile(stageRoot, dstRoot, bundleSrc, bundleDst, "staged repository", st.Size(), budget); err != nil {
		return api.GuestSeedItem{}, "", err
	}
	var patchDst string
	if s.PatchRel != "" {
		patchSrc, err := cleanStageRel(s.PatchRel)
		if err != nil {
			return api.GuestSeedItem{}, "", err
		}
		pst, err := stageRoot.Lstat(patchSrc)
		if err != nil || !pst.Mode().IsRegular() {
			return api.GuestSeedItem{}, "", UserError("seed_failed", fmt.Sprintf("staged patch for %s is missing", s.Name), "Run the command again.")
		}
		patchDst = strconv.Itoa(idx) + ".patch"
		if err := copyBudgetedSeedFile(stageRoot, dstRoot, patchSrc, patchDst, "staged patch", pst.Size(), budget); err != nil {
			return api.GuestSeedItem{}, "", err
		}
	}
	var untrackedDst string
	if s.UntrackedRel != "" {
		untrackedSrc, err := cleanStageRel(s.UntrackedRel)
		if err != nil {
			return api.GuestSeedItem{}, "", err
		}
		ust, err := stageRoot.Lstat(untrackedSrc)
		if err != nil || !ust.IsDir() || ust.Mode()&os.ModeSymlink != 0 {
			return api.GuestSeedItem{}, "", UserError("seed_failed", "staged untracked files folder is missing", "Run the command again.")
		}
		untrackedDst = "untracked-" + strconv.Itoa(idx)
		if err := dstRoot.MkdirAll(untrackedDst, 0o700); err != nil {
			return api.GuestSeedItem{}, "", fmt.Errorf("create staged untracked folder: %w", err)
		}
		if err := copyStageTreeWalk(stageRoot, untrackedSrc, dstRoot, untrackedDst, true, 0, budget); err != nil {
			return api.GuestSeedItem{}, "", err
		}
	}
	destRel := s.Name
	itemCwd := ""
	if single {
		destRel = ""
		itemCwd = cwdRel
	}
	return api.GuestSeedItem{
		Name:         s.Name,
		DestRel:      destRel,
		Branch:       s.Branch,
		Detached:     s.Detached,
		Origin:       s.Origin,
		UserName:     s.UserName,
		UserEmail:    s.UserEmail,
		BundleRel:    bundleDst,
		PatchRel:     patchDst,
		UntrackedRel: untrackedDst,
		CwdRel:       itemCwd,
	}, head, nil
}

func recordMicroVMSeeds(m *Manifest, records []api.SeedRepoRecord) {
	m.SeedRepos = records
	for _, r := range records {
		if r.SeedHead == "" {
			continue
		}
		if m.SeedHeads == nil {
			m.SeedHeads = map[string]string{}
		}
		m.SeedHeads[r.Dir] = r.SeedHead
	}
	rebindSeededSetupHooks(m)
}

const maxBundleHeaderScanBytes = 64 << 10

// parseGitBundleHeadFromRoot parses the plain-text v2/v3 git bundle header in
// pure Go to read the commit OID for branch (or HEAD when detached) without
// requiring git on the host.
func parseGitBundleHeadFromRoot(root *os.Root, rel, branch string, detached bool) (string, error) {
	f, err := root.Open(rel)
	if err != nil {
		return "", fmt.Errorf("open bundle %s: %w", rel, err)
	}
	defer f.Close()

	wantRef := "refs/heads/" + branch
	allowFallback := false
	if detached || branch == "" || branch == "HEAD" {
		wantRef = "HEAD"
		allowFallback = branch == ""
	}
	lr := &io.LimitedReader{R: f, N: maxBundleHeaderScanBytes + 1}
	sc := bufio.NewScanner(lr)
	first := true
	sawBlank := false
	fallback := ""
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if first {
			first = false
			if !strings.HasPrefix(line, "# v2 git bundle") && !strings.HasPrefix(line, "# v3 git bundle") {
				return "", fmt.Errorf("invalid git bundle header in %s", rel)
			}
			continue
		}
		if line == "" {
			sawBlank = true
			break
		}
		if strings.HasPrefix(line, "@") || strings.HasPrefix(line, "-") {
			continue
		}
		oid, ref, ok := strings.Cut(line, " ")
		if !ok || !api.IsValidGitOID(oid) {
			continue
		}
		if fallback == "" {
			fallback = oid
		}
		if ref == wantRef {
			return oid, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("read git bundle header %s: %w", rel, err)
	}
	if !sawBlank && lr.N == 0 {
		return "", fmt.Errorf("git bundle header in %s exceeds %d-byte limit", rel, maxBundleHeaderScanBytes)
	}
	if allowFallback && fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("git bundle %s contains no matching ref %s", rel, wantRef)
}

func seedMicroVMWorkspaceCopy(m *Manifest, stageDir, workDir string, ws *api.WorkspaceCopySpec) error {
	stageRoot, rel, err := openValidatedStageDir(stageDir, ws.StageRel, "upload", "workspace")
	if err != nil {
		return err
	}
	defer stageRoot.Close()
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return fmt.Errorf("create microvm work folder: %w", err)
	}
	dstRoot, err := os.OpenRoot(workDir)
	if err != nil {
		return fmt.Errorf("open microvm work folder: %w", err)
	}
	defer dstRoot.Close()
	if err := copyStageTreeToRoot(stageRoot, rel, dstRoot, false); err != nil {
		return err
	}
	return ensureGuestCwdSubdir(workDir, m)
}
