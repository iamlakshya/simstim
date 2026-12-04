package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// UploadMirrorStage uploads a PreparedMirror's git bundle/patch/untracked files
// or non-git folder tree into the session's staging SFTP folder.
func UploadMirrorStage(sc *sftp.Client, m *PreparedMirror) ([]api.SeedRepoSpec, *api.WorkspaceCopySpec, error) {
	if m == nil {
		return nil, nil, nil
	}
	switch m.Mode {
	case MirrorModeGit:
		if m.Seed == nil {
			return nil, nil, nil
		}
		spec, err := uploadMirrorGitSeed(sc, m.Seed, m.CopyMax, m.homeDir, m.explicitHome)
		if err != nil {
			return nil, nil, err
		}
		return []api.SeedRepoSpec{spec}, nil, nil
	case MirrorModeCopy:
		if m.CopyDir == "" {
			return nil, nil, nil
		}
		if err := uploadMirrorCopyTree(sc, m.CopyDir, m.homeDir, m.explicitHome, "workspace", m.CopyMax, DefaultCPMaxEntries, m.MirrorPrivate); err != nil {
			return nil, nil, err
		}
		return nil, &api.WorkspaceCopySpec{StageRel: "workspace"}, nil
	default:
		return nil, nil, fmt.Errorf("unknown mirror mode %q", m.Mode)
	}
}

func uploadMirrorGitSeed(sc *sftp.Client, s *PreparedMirrorSeed, cpMax int64, homeDir string, explicitHome bool) (api.SeedRepoSpec, error) {
	if cpMax <= 0 {
		cpMax = DefaultCPMaxBytes
	}
	if err := sc.MkdirAll("seeds"); err != nil {
		return api.SeedRepoSpec{}, fmt.Errorf("create seeds staging folder: %w", err)
	}
	bundleRel := "seeds/0.bundle"
	if err := uploadStageFile(sc, s.BundlePath, bundleRel); err != nil {
		return api.SeedRepoSpec{}, fmt.Errorf("upload mirror bundle %s: %w", s.Name, err)
	}
	var patchRel string
	if s.PatchPath != "" {
		patchRel = "seeds/0.patch"
		if err := uploadStageFile(sc, s.PatchPath, patchRel); err != nil {
			return api.SeedRepoSpec{}, fmt.Errorf("upload mirror patch %s: %w", s.Name, err)
		}
	}
	var untrackedRel string
	if len(s.UntrackedFiles) > 0 {
		untrackedRel = "untracked/0"
		if err := sc.MkdirAll(untrackedRel); err != nil {
			return api.SeedRepoSpec{}, fmt.Errorf("create untracked staging folder: %w", err)
		}
		realTop, err := filepath.EvalSymlinks(s.UntrackedTop)
		if err != nil {
			return api.SeedRepoSpec{}, fmt.Errorf("resolve repository %s: %w", s.UntrackedTop, err)
		}
		folders, err := privateFolderInfosForHome(homeDir, explicitHome)
		if err != nil {
			return api.SeedRepoSpec{}, fmt.Errorf("check private folders: %w", err)
		}
		baseDir, why, err := openCheckedBaseDir(realTop, folders)
		if err != nil {
			return api.SeedRepoSpec{}, fmt.Errorf("open repository %s: %w", s.UntrackedTop, err)
		}
		if why != "" {
			return api.SeedRepoSpec{}, mirrorRefusedUploadError(s.UntrackedTop, why)
		}
		defer baseDir.Close()
		remaining := cpMax - s.PatchSize
		if remaining < 0 {
			remaining = 0
		}
		for _, rel := range s.UntrackedFiles {
			n, werr := uploadCheckedMirrorFile(sc, baseDir, rel, path.Join(untrackedRel, rel), remaining)
			if werr != nil {
				if errors.Is(werr, errCopyTooBig) {
					return api.SeedRepoSpec{}, mirrorDirtyTooBigError((cpMax-remaining)+n, cpMax)
				}
				return api.SeedRepoSpec{}, werr
			}
			remaining -= n
		}
	}
	// Leave UserName/UserEmail unset on SeedRepoSpec for mirrored sessions:
	// git identity is written into $HOME/.gitconfig by applyStartMirrorHome so
	// refreshes on start and resume take effect without repo-local .git/config
	// shadowing them.
	return api.SeedRepoSpec{
		Name:         s.Name,
		Branch:       s.Branch,
		Detached:     s.Detached,
		Origin:       s.Origin,
		BundleRel:    bundleRel,
		PatchRel:     patchRel,
		UntrackedRel: untrackedRel,
	}, nil
}

func uploadStageFile(sc *sftp.Client, localPath, remoteRel string) error {
	in, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", localPath, err)
	}
	defer in.Close()
	out, err := sc.OpenFile(remoteRel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("create staged %s: %w", remoteRel, err)
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("write staged %s: %w", remoteRel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staged %s: %w", remoteRel, closeErr)
	}
	return nil
}

func uploadMirrorCopyTree(sc *sftp.Client, localDir, homeDir string, explicitHome bool, stageRel string, maxBytes int64, maxEntries int, mirrorPrivate string) error {
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	entries, _, _, _, err := collectMirrorCopyDirForHome(localDir, homeDir, explicitHome, maxBytes, maxEntries, mirrorPrivate)
	if err != nil {
		return err
	}
	if err := sc.MkdirAll(stageRel); err != nil {
		return fmt.Errorf("create staging workspace: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(localDir)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", CleanPath(localDir), err)
	}
	folders, err := privateFolderInfosForHome(homeDir, explicitHome)
	if err != nil {
		return fmt.Errorf("check private folders: %w", err)
	}
	baseDir, why, err := openCheckedBaseDir(realBase, folders)
	if err != nil {
		return fmt.Errorf("open %s: %w", CleanPath(localDir), err)
	}
	if why != "" {
		return mirrorRefusedUploadError(localDir, why)
	}
	defer baseDir.Close()
	remaining := maxBytes
	for _, e := range entries {
		target := path.Join(stageRel, e.remoteRel)
		if e.isDir {
			if err := sc.MkdirAll(target); err != nil {
				return fmt.Errorf("create staged folder %s: %w", e.remoteRel, err)
			}
			continue
		}
		n, werr := uploadCheckedMirrorFile(sc, baseDir, e.rootRel, target, remaining)
		if werr != nil {
			if errors.Is(werr, errCopyTooBig) {
				return copyTooBigError((maxBytes-remaining)+n, maxBytes)
			}
			return werr
		}
		remaining -= n
	}
	return nil
}

func mirrorRefusedUploadError(name, why string) *UserError {
	return &UserError{
		Msg:  fmt.Sprintf("refused to upload %s: %s", CleanPath(name), why),
		Hint: "Ensure mirrored workspace files are regular files without symbolic links or private paths, then try again.",
		Code: "copy_sensitive",
		Kind: KindRefused,
	}
}

func uploadCheckedMirrorFile(sc *sftp.Client, baseDir *checkedBaseDir, rel, target string, remaining int64) (int64, error) {
	in, fi, why, err := baseDir.openRegular(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("open %s: %w", rel, err)
	}
	if why != "" {
		return 0, mirrorRefusedUploadError(rel, why)
	}
	if err := sc.MkdirAll(path.Dir(target)); err != nil {
		_ = in.Close()
		return 0, fmt.Errorf("create staged folder for %s: %w", rel, err)
	}
	n, werr := writeRemoteFile(sc, target, in, remaining, true)
	_ = in.Close()
	if werr != nil {
		return n, werr
	}
	if err := sc.Chmod(target, fi.Mode().Perm()); err != nil {
		return 0, fmt.Errorf("set permissions on staged %s: %w", rel, err)
	}
	return n, nil
}

// ApplyMirrorNewArgs populates NewArgs fields for a deferred mirrored session.
func ApplyMirrorNewArgs(a *NewArgs, m *PreparedMirror) {
	if a == nil || m == nil {
		return
	}
	a.SeedWorkspace = true
	a.Cwd = ""
	a.DeferStart = true
	a.GuestHome = m.GuestHome
	a.WorkspaceGuest = m.WorkspaceGuest
	a.GuestCwd = m.GuestCwd
	a.GitUserName = m.GitUserName
	a.GitUserEmail = m.GitUserEmail
	a.RepoSandboxFile = m.SandboxFile
	a.RepoSetup = m.SetupScripts
	if a.Name == "" && m.DefaultName != "" {
		a.Name = m.DefaultName
	}
	if a.Repo == "" && m.RepoOrigin != "" {
		a.Repo = m.RepoOrigin
	}
}

// StartMirroredSession creates a deferred mirrored session on conn, uploads the
// prepared repository/folder over stage SFTP, and starts it with refreshed
// non-secret agent settings and git identity (decision 0061).
func StartMirroredSession(ctx context.Context, conn *Conn, h Host, a NewArgs, m *PreparedMirror) (*Session, error) {
	return StartMirroredSessionWith(ctx, conn, h, a, m, conn.NewSession)
}

// StartMirroredSessionWith is StartMirroredSession using createSession (such as
// the CLI's interactive startSession loop) to create the deferred session, ask
// hash-bound repository grant questions, and emit start notes before uploading.
func StartMirroredSessionWith(
	ctx context.Context,
	conn *Conn,
	h Host,
	a NewArgs,
	m *PreparedMirror,
	createSession func(context.Context, NewArgs) (*Session, error),
) (*Session, error) {
	if !conn.HasFeature(api.FeatureMirror) || !conn.HasFeature(api.FeatureSFTP) || !conn.HasFeature(api.FeatureSeed) {
		return nil, helperOldError(h.Name, "to mirror laptop folders", "helper_old")
	}
	if (a.Continue || (m != nil && m.Conversations != nil)) && !conn.HasFeature(api.FeatureContinue) {
		return nil, helperOldError(h.Name, "for --continue", "helper_old")
	}
	if err := conn.RequireSSHKeysContext(ctx, a); err != nil {
		return nil, err
	}
	secrets := a.Secrets
	secretBinds := a.SecretBinds
	exposedSecrets := a.ExposedSecrets
	sshKeys := a.SSHKeys
	a.Secrets = nil
	a.SecretBinds = nil
	a.ExposedSecrets = nil
	a.SSHKeys = nil
	a.HostName = h.Name
	if len(m.CopyItems) > 0 {
		a.CopyIn = ToAPICopyInSpecs(m.CopyItems)
	}
	ApplyMirrorNewArgs(&a, m)

	if createSession == nil {
		createSession = conn.NewSession
	}
	s, err := createSession(ctx, a)
	if err != nil {
		return nil, err
	}
	cleanupDeferred := func(origErr error) error {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if _, derr := conn.Delete(cctx, s.ID); derr != nil {
			return attachMirrorCleanupError(origErr, h.Name, s.ID, derr)
		}
		return origErr
	}

	copyFiles, seeds, wsCopy, convCopy, err := uploadMirroredStageFiles(ctx, h, s.ID, m)
	if err != nil {
		return nil, cleanupDeferred(err)
	}

	sctx, scancel := context.WithTimeout(ctx, 10*time.Minute)
	defer scancel()
	started, err := conn.StartDeferred(sctx, api.SessionStartArgs{
		ID:               s.ID,
		CopyFiles:        copyFiles,
		Seeds:            seeds,
		WorkspaceCopy:    wsCopy,
		ConversationCopy: convCopy,
		HomeFiles:        m.HomeFiles,
		HomeCleanDirs:    m.HomeCleanDirs,
		LeftOnLaptop:     m.LeftOnLaptop,
		GitUserName:      m.GitUserName,
		GitUserEmail:     m.GitUserEmail,
		Secrets:          secrets,
		SecretBinds:      secretBinds,
		ExposedSecrets:   exposedSecrets,
		SSHKeys:          sshKeys,
	})
	if err != nil {
		if _, leftRecord := StartFailedSessionData(err); !leftRecord {
			return nil, cleanupDeferred(err)
		}
		return nil, err
	}
	if len(s.Notes) > 0 {
		started.Notes = append(slices.Clone(s.Notes), started.Notes...)
	}
	return started, nil
}

// ResumeMirroredSession refreshes laptop agent settings and git identity before
// resuming a mirrored session on conn (decision 0061).
func ResumeMirroredSession(ctx context.Context, conn *Conn, sessionID, localDir, agentKind string, a ResumeArgs) (*ResumeResult, error) {
	a.ID = sessionID
	if conn.HasFeature(api.FeatureMirror) {
		ref, err := PrepareMirrorRefresh(ctx, localDir, agentKind)
		if err != nil {
			return nil, err
		}
		a.RefreshMirror = true
		a.HomeFiles = ref.HomeFiles
		a.HomeCleanDirs = ref.HomeCleanDirs
		a.GitUserName = ref.GitUserName
		a.GitUserEmail = ref.GitUserEmail
	}
	return conn.Resume(ctx, a)
}

func uploadMirroredStageFiles(
	ctx context.Context,
	h Host,
	sessionID string,
	m *PreparedMirror,
) ([]api.CopyInFile, []api.SeedRepoSpec, *api.WorkspaceCopySpec, *api.ConversationCopySpec, error) {
	uctx, ucancel := context.WithTimeout(ctx, 10*time.Minute)
	defer ucancel()
	sc, closer, err := OpenStageSFTP(uctx, h, sessionID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	stopUploadCancel := context.AfterFunc(uctx, func() { _ = closer.Close() })
	defer stopUploadCancel()
	var copyFiles []api.CopyInFile
	if len(m.CopyItems) > 0 {
		copyFiles, err = UploadCopyIn(sc, m.CopyItems, m.CopyInMax, DefaultCopyInMaxEntries)
		if err != nil {
			_ = closer.Close()
			if uerr := uctx.Err(); uerr != nil {
				return nil, nil, nil, nil, uerr
			}
			return nil, nil, nil, nil, err
		}
	}
	seeds, wsCopy, err := UploadMirrorStage(sc, m)
	var convCopy *api.ConversationCopySpec
	if err == nil && m != nil && m.Conversations != nil {
		convCopy, err = UploadConversationStage(sc, m.Conversations, m.CopyMax)
	}
	stopUploadCancel()
	closeErr := closer.Close()
	if err != nil {
		if uerr := uctx.Err(); uerr != nil {
			return nil, nil, nil, nil, uerr
		}
		return nil, nil, nil, nil, err
	}
	if closeErr != nil {
		if uerr := uctx.Err(); uerr != nil {
			return nil, nil, nil, nil, uerr
		}
		return nil, nil, nil, nil, fmt.Errorf("close staging SFTP connection: %w", closeErr)
	}
	return copyFiles, seeds, wsCopy, convCopy, nil
}

type deferredCleanupError struct {
	*UserError
	err error
}

func (e *deferredCleanupError) Unwrap() error { return e.err }

func (e *deferredCleanupError) As(target any) bool {
	if p, ok := target.(**UserError); ok {
		*p = e.UserError
		return true
	}
	return false
}

func attachMirrorCleanupError(origErr error, hostName, sessionID string, cleanupErr error) error {
	addr := sessionID
	if hostName != "" {
		addr = hostName + "/" + sessionID
	}
	rmArg := "<host>/<session>"
	if (hostName == "" || ValidHostName(hostName)) && api.ValidSessionID(sessionID) {
		rmArg = ShellQuote(addr)
	}
	code, kind := "cleanup_failed", KindFailed
	var data json.RawMessage
	msg := strings.TrimRight(strings.TrimSpace(origErr.Error()), ".")
	var ue *UserError
	if errors.As(origErr, &ue) && ue != nil {
		if ue.Code != "" {
			code = ue.Code
		}
		kind = ue.Kind
		data = ue.Data
		msg = strings.TrimRight(strings.TrimSpace(ue.Msg), ".")
	} else if errors.Is(origErr, context.Canceled) {
		code = "cancelled"
		kind = KindCancelled
	}
	note := fmt.Sprintf("Staged session %s could not be removed (%v)", CleanLine(addr), cleanupErr)
	if msg == "" {
		msg = note
	} else {
		msg = msg + ". " + note
	}
	return &deferredCleanupError{
		UserError: &UserError{
			Msg:  msg,
			Hint: brand.Name + " rm " + rmArg,
			Code: code,
			Data: data,
			Kind: kind,
		},
		err: errors.Join(origErr, cleanupErr),
	}
}
