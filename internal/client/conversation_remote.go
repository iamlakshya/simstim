package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

type remoteConvFile struct {
	remotePath string
	destRel    string // relative under laptop homeDir
	size       int64
	modTime    time.Time
}

func listRemoteConversationFiles(ctx context.Context, sc *sftp.Client, s *Session, agent agents.Agent, localProjectDir string, maxBytes int64, maxEntries int) ([]remoteConvFile, string, []string, error) {
	spec := agent.Conversations
	baseDir, err := api.CheckMirrorHomeRelPath(spec.Dir)
	if err != nil {
		return nil, "", nil, nil //nolint:nilerr // invalid table dir yields no remote files
	}
	remoteHome := remoteConversationHome(s)
	if remoteHome == "" {
		return nil, "", nil, nil
	}
	remoteBase := path.Join(remoteHome, baseDir)
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	if maxEntries <= 0 {
		maxEntries = DefaultCPMaxEntries
	}
	opt := CopyOptions{
		MaxBytes:           maxBytes,
		MaxEntries:         maxEntries,
		RemoteHome:         remoteHome,
		AllowedRemoteRoots: []string{remoteHome},
	}
	if err := checkNoRemoteSymlinkAncestors(sc, remoteBase, "", opt, true); err != nil {
		return nil, "", nil, err
	}

	localCwd := CanonicalFolder(localProjectDir)
	remoteCwd := remoteConversationCwd(s, localCwd)
	switch spec.Layout {
	case agents.ConversationLayoutSlugDir:
		return listRemoteSlugDir(ctx, sc, baseDir, remoteBase, remoteCwd, localCwd, s, opt)
	case agents.ConversationLayoutJSONLCWD:
		return listRemoteJSONLCWD(ctx, sc, baseDir, remoteBase, remoteCwd, localCwd, s, spec.FileSuffix, opt)
	default:
		return nil, "", nil, nil
	}
}

func listRemoteSlugDir(ctx context.Context, sc *sftp.Client, baseDir, remoteBase, remoteCwd, localCwd string, s *Session, opt CopyOptions) ([]remoteConvFile, string, []string, error) {
	localSlug := agents.ConversationSlug(localCwd)
	if localSlug == "" {
		return nil, "", nil, nil
	}
	targetDir := path.Join(baseDir, localSlug)
	var srcDir string
	for _, cand := range remoteCandidateDirs(s, remoteCwd, localCwd) {
		slug := agents.ConversationSlug(cand)
		if slug == "" {
			continue
		}
		p := path.Join(remoteBase, slug)
		st, err := sc.Lstat(p)
		if err == nil && st.Mode()&fs.ModeSymlink == 0 && st.IsDir() {
			srcDir = p
			break
		}
	}
	if srcDir == "" {
		return nil, targetDir, nil, nil
	}
	if err := checkNoRemoteSymlinkAncestors(sc, srcDir, "", opt, true); err != nil {
		return nil, targetDir, nil, err
	}
	var out []remoteConvFile
	var skipped []string
	var total int64
	budget := newConvWalkBudget(opt.MaxEntries)
	if err := walkRemoteConvDir(ctx, sc, srcDir, targetDir, 0, opt, budget, &out, &skipped, &total); err != nil {
		return nil, targetDir, nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].destRel < out[j].destRel })
	return out, targetDir, skipped, nil
}

func newConvWalkBudget(maxEntries int) *walkBudget {
	if maxEntries <= 0 {
		maxEntries = DefaultCPMaxEntries
	}
	return newWalkBudget(
		maxEntries,
		fmt.Sprintf("session conversation holds more than %d entries", maxEntries),
		"Copy specific files with cp instead.",
		"the remote folder",
	)
}

func walkRemoteConvDir(ctx context.Context, sc *sftp.Client, remoteDir, destPrefix string, depth int, opt CopyOptions, budget *walkBudget, out *[]remoteConvFile, skipped *[]string, total *int64) error {
	if err := budget.checkDepth(depth); err != nil {
		return err
	}
	entries, err := readDirBoundedContext(ctx, sc, remoteDir, budget)
	if err != nil {
		var ue *UserError
		if errors.As(err, &ue) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("list %s in session: %w", remoteDir, err)
	}
	for _, fi := range entries {
		name := fi.Name()
		childRemote := path.Join(remoteDir, name)
		childDest := path.Join(destPrefix, name)
		if fi.Mode()&fs.ModeSymlink != 0 {
			budget.addSkipped(skipped, childDest+" (symbolic link)")
			continue
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			budget.addSkipped(skipped, childDest+" (special file)")
			continue
		}
		if err := validateRelEntry(childDest); err != nil {
			return err
		}
		if fi.IsDir() {
			if err := walkRemoteConvDir(ctx, sc, childRemote, childDest, depth+1, opt, budget, out, skipped, total); err != nil {
				return err
			}
			continue
		}
		if err := appendRemoteConvFile(childRemote, childDest, fi, opt, budget, out, skipped, total); err != nil {
			return err
		}
	}
	return nil
}

func listRemoteJSONLCWD(ctx context.Context, sc *sftp.Client, baseDir, remoteBase, remoteCwd, localCwd string, s *Session, suffix string, opt CopyOptions) ([]remoteConvFile, string, []string, error) {
	st, err := sc.Lstat(remoteBase)
	if err != nil || st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
		return nil, baseDir, nil, nil //nolint:nilerr // missing remote conversation folder means no conversations yet
	}
	want := map[string]bool{}
	for _, cand := range remoteCandidateDirs(s, remoteCwd, localCwd) {
		want[cand] = true
	}
	var out []remoteConvFile
	var skipped []string
	var total int64
	budget := newConvWalkBudget(opt.MaxEntries)
	if err := walkRemoteJSONLDir(ctx, sc, remoteBase, baseDir, suffix, 0, want, opt, budget, &out, &skipped, &total); err != nil {
		return nil, baseDir, nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].destRel < out[j].destRel })
	return out, baseDir, skipped, nil
}

func walkRemoteJSONLDir(ctx context.Context, sc *sftp.Client, remoteDir, destPrefix, suffix string, depth int, want map[string]bool, opt CopyOptions, budget *walkBudget, out *[]remoteConvFile, skipped *[]string, total *int64) error {
	if err := budget.checkDepth(depth); err != nil {
		return err
	}
	entries, err := readDirBoundedContext(ctx, sc, remoteDir, budget)
	if err != nil {
		var ue *UserError
		if errors.As(err, &ue) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("list %s in session: %w", remoteDir, err)
	}
	for _, fi := range entries {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		name := fi.Name()
		childRemote := path.Join(remoteDir, name)
		childDest := path.Join(destPrefix, name)
		if fi.Mode()&fs.ModeSymlink != 0 {
			budget.addSkipped(skipped, childDest+" (symbolic link)")
			continue
		}
		if err := validateRelEntry(childDest); err != nil {
			return err
		}
		if fi.IsDir() {
			if err := walkRemoteJSONLDir(ctx, sc, childRemote, childDest, suffix, depth+1, want, opt, budget, out, skipped, total); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if suffix != "" && !strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix)) {
			continue
		}
		if !remoteJSONLMatchesCWD(sc, childRemote, want) {
			continue
		}
		if err := appendRemoteConvFile(childRemote, childDest, fi, opt, budget, out, skipped, total); err != nil {
			return err
		}
	}
	return nil
}

func appendRemoteConvFile(remotePath, destRel string, fi fs.FileInfo, opt CopyOptions, budget *walkBudget, out *[]remoteConvFile, skipped *[]string, total *int64) error {
	cleanDest, perr := api.CheckMirrorHomeRelPath(destRel)
	if perr != nil {
		budget.addSkipped(skipped, destRel+" (skipped private name)")
		return nil //nolint:nilerr // private names are intentionally skipped rather than failing the copy
	}
	if len(*out)+1 > opt.MaxEntries {
		return &UserError{
			Msg:  fmt.Sprintf("session conversation holds more than %d files", opt.MaxEntries),
			Hint: "Copy specific files with cp instead.",
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	*total += fi.Size()
	if *total > opt.MaxBytes {
		return copyTooBigError(*total, opt.MaxBytes)
	}
	*out = append(*out, remoteConvFile{
		remotePath: remotePath,
		destRel:    cleanDest,
		size:       fi.Size(),
		modTime:    fi.ModTime(),
	})
	return nil
}

func remoteJSONLMatchesCWD(sc *sftp.Client, remotePath string, want map[string]bool) bool {
	rf, err := sc.Open(remotePath)
	if err != nil {
		return false
	}
	defer rf.Close()
	cwd, ok := readJSONLCWD(rf)
	return ok && want[cwd]
}

func remoteConversationHome(s *Session) string {
	if s == nil {
		return ""
	}
	if api.IsWalled(s.Wall) {
		if s.Wall.GuestHome != "" {
			return s.Wall.GuestHome
		}
		return GuestHomeDir
	}
	return ""
}

func remoteConversationCwd(s *Session, fallback string) string {
	if s != nil {
		if strings.HasPrefix(s.Cwd, "/") {
			return s.Cwd
		}
		if s.Wall != nil && strings.HasPrefix(s.Wall.WorkspaceGuest, "/") {
			return s.Wall.WorkspaceGuest
		}
	}
	return fallback
}

func cleanCandidatePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	hadWinPrefix := strings.HasPrefix(p, `\\?\`)
	p = strings.TrimPrefix(p, `\\?\`)
	if strings.HasPrefix(p, "/") && !strings.ContainsRune(p, '\\') {
		return path.Clean(p)
	}
	if hadWinPrefix || (len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) {
		return path.Clean(strings.ReplaceAll(p, `\`, "/"))
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func remoteCandidateDirs(s *Session, remoteCwd, localCwd string) []string {
	var out []string
	add := func(p string) {
		c := cleanCandidatePath(p)
		if c != "" && c != "." && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	add(remoteCwd)
	if s != nil && s.Wall != nil {
		add(s.Wall.WorkspaceGuest)
	}
	add(localCwd)
	return out
}

// UploadConversationStage uploads a PreparedConversation's scanned snapshot
// files under conversations/<DestRel> inside the session's staging SFTP folder.
func UploadConversationStage(sc *sftp.Client, conv *PreparedConversation, maxBytes int64) (*api.ConversationCopySpec, error) {
	if conv == nil || len(conv.Files) == 0 {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	if conv.snapshotDir == "" {
		return nil, errors.New("conversation snapshot is missing")
	}
	root, err := os.OpenRoot(conv.snapshotDir)
	if err != nil {
		return nil, fmt.Errorf("open conversation snapshot folder: %w", err)
	}
	defer root.Close()

	const stageRel = "conversations"
	if err := sc.MkdirAll(stageRel); err != nil {
		return nil, fmt.Errorf("create conversation staging folder: %w", err)
	}
	remaining := maxBytes
	for _, cf := range conv.Files {
		if cf.snapshotRel == "" {
			return nil, fmt.Errorf("conversation file %s has no scanned snapshot", cf.SrcRel)
		}
		fi, err := root.Lstat(cf.snapshotRel)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("conversation snapshot for %s is missing or invalid", cf.SrcRel)
		}
		target := path.Join(stageRel, cf.DestRel)
		if err := sc.MkdirAll(path.Dir(target)); err != nil {
			return nil, fmt.Errorf("create staged folder for %s: %w", cf.DestRel, err)
		}
		in, err := root.Open(cf.snapshotRel)
		if err != nil {
			return nil, fmt.Errorf("open conversation snapshot %s: %w", cf.SrcRel, err)
		}
		n, werr := writeRemoteFile(sc, target, in, remaining, true)
		_ = in.Close()
		if werr != nil {
			if errors.Is(werr, errCopyTooBig) {
				return nil, copyTooBigError((maxBytes-remaining)+n, maxBytes)
			}
			return nil, werr
		}
		remaining -= n
		_ = sc.Chmod(target, 0o600)
	}
	return &api.ConversationCopySpec{StageRel: stageRel, MaxBytes: maxBytes}, nil
}
