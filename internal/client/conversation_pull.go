package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/client/review"
)

// ConversationProbe summarizes remote conversation files available to bring
// back from a session to this laptop (decision 0067).
type ConversationProbe struct {
	AgentKind   string
	LocalTarget string // tilde-friendly destination folder for display
	TotalFiles  int
	NewFiles    int
	NewBytes    int64
}

// PullConversationOptions controls PullSessionConversation.
type PullConversationOptions struct {
	HomeDir        string
	Force          bool
	AllowFlagged   bool
	MaxBytes       int64
	Secrets        map[string]string
	ConfirmFlagged func(res review.Result) (bool, error)
}

// PullConversationResult reports what PullSessionConversation wrote locally.
type PullConversationResult struct {
	AgentKind   string
	LocalTarget string
	Files       int
	Bytes       int64
	Unchanged   int
	Skipped     []string
	Diverged    []string
}

// ProbeSessionConversation checks whether session s has new or updated
// conversation files for localProjectDir compared to the laptop's homeDir.
func ProbeSessionConversation(ctx context.Context, h Host, s *Session, localProjectDir, homeDir string) (ConversationProbe, error) {
	if s == nil {
		return ConversationProbe{}, nil
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		return ConversationProbe{}, nil
	}
	sc, closer, err := OpenSessionSFTPForRead(ctx, h, s)
	if err != nil {
		return ConversationProbe{}, err
	}
	defer closer.Close()
	return ProbeSessionConversationOn(sc, s, localProjectDir, homeDir)
}

// ProbeSessionConversationOn probes remote conversation files over an open SFTP client.
func ProbeSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir, homeDir string) (ConversationProbe, error) {
	if s == nil {
		return ConversationProbe{}, nil
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		return ConversationProbe{}, nil
	}
	homeDir = resolveConversationHome(homeDir)
	if homeDir == "" {
		return ConversationProbe{}, nil
	}
	files, targetDir, _, err := listRemoteConversationFiles(sc, s, agent, localProjectDir, DefaultCPMaxBytes, DefaultCPMaxEntries)
	if err != nil {
		return ConversationProbe{}, err
	}
	probe := ConversationProbe{
		AgentKind:   agent.Kind,
		LocalTarget: tildeTarget(homeDir, targetDir),
		TotalFiles:  len(files),
	}
	root, rerr := os.OpenRoot(homeDir)
	if rerr == nil {
		defer root.Close()
	}
	for _, rf := range files {
		if isRemoteConvUpdated(sc, root, rf) {
			probe.NewFiles++
			probe.NewBytes += rf.size
		}
	}
	return probe, nil
}

// PullSessionConversation copies new or updated project conversation files from
// session s back into the laptop's home folder safely inside os.Root (decision 0067).
func PullSessionConversation(ctx context.Context, h Host, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	if s == nil {
		return PullConversationResult{}, errors.New("missing session")
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		return PullConversationResult{}, nil
	}
	sc, closer, err := OpenSessionSFTPForRead(ctx, h, s)
	if err != nil {
		return PullConversationResult{}, err
	}
	defer closer.Close()
	return PullSessionConversationOn(sc, s, localProjectDir, opt)
}

// PullSessionConversationOn copies remote conversation files over an open SFTP
// client into the laptop's home folder inside os.Root without following
// symlinks, checking path safety, case collisions, caps, gateway sentinels and
// known secrets, and preserving diverged local transcripts unless Force is set.
func PullSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	if s == nil {
		return PullConversationResult{}, errors.New("missing session")
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		return PullConversationResult{}, nil
	}
	homeDir := resolveConversationHome(opt.HomeDir)
	if homeDir == "" {
		return PullConversationResult{}, errors.New("cannot locate local home folder")
	}
	maxBytes := opt.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	opt.MaxBytes = maxBytes

	files, targetDir, skipped, err := listRemoteConversationFiles(sc, s, agent, localProjectDir, maxBytes, DefaultCPMaxEntries)
	if err != nil {
		return PullConversationResult{}, err
	}
	res := PullConversationResult{
		AgentKind:   agent.Kind,
		LocalTarget: tildeTarget(homeDir, targetDir),
		Skipped:     skipped,
	}
	if len(files) == 0 {
		return res, nil
	}

	destRels := make([]string, len(files))
	for i, f := range files {
		destRels[i] = f.destRel
	}
	if err := checkCaseCollisions(destRels); err != nil {
		return PullConversationResult{}, err
	}

	root, err := os.OpenRoot(homeDir)
	if err != nil {
		return PullConversationResult{}, fmt.Errorf("open home folder %s: %w", CleanPath(homeDir), err)
	}
	defer root.Close()

	staged, createdDirs, findings, unchanged, diverged, err := stageRemoteConversations(sc, root, files, maxBytes, opt)
	if err != nil {
		return PullConversationResult{}, err
	}
	cleanup := func() { cleanupStaged(root, staged.items, createdDirs) }

	if findings.Flagged() && !opt.AllowFlagged {
		if err := handleConvFlagged(findings, opt); err != nil {
			cleanup()
			return PullConversationResult{}, err
		}
	}
	for _, st := range staged.items {
		if err := root.Rename(st.tmpRel, st.destRel); err != nil {
			cleanup()
			return PullConversationResult{}, fmt.Errorf("install conversation %s: %w", st.destRel, err)
		}
	}
	res.Files = len(staged.items)
	res.Bytes = staged.bytes
	res.Unchanged = unchanged
	res.Diverged = diverged
	return res, nil
}

type stagedConversations struct {
	items []stagedFile
	bytes int64
}

func stageRemoteConversations(sc *sftp.Client, root *os.Root, files []remoteConvFile, maxBytes int64, opt PullConversationOptions) (stagedConversations, []string, review.Result, int, []string, error) {
	var staged stagedConversations
	var createdDirs []string
	var findings review.Result
	var diverged []string
	var unchanged int
	cleanup := func() { cleanupStaged(root, staged.items, createdDirs) }

	remaining := maxBytes
	for _, f := range files {
		if err := ensureNoSymlinkAncestors(root, f.destRel); err != nil {
			cleanup()
			return stagedConversations{}, nil, review.Result{}, 0, nil, err
		}
		if why := privateName(path.Base(f.destRel)); why != "" {
			cleanup()
			return stagedConversations{}, nil, review.Result{}, 0, nil, &UserError{
				Msg:  fmt.Sprintf("refused conversation file %s: %s", CleanPath(f.destRel), why),
				Hint: "Remove private files from the session before pulling its conversation.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		tmpRel, written, fileFindings, skipKind, werr := downloadAndCheckConversationFile(sc, root, f, remaining, opt, &createdDirs)
		if werr != nil {
			cleanup()
			return stagedConversations{}, nil, review.Result{}, 0, nil, werr
		}
		switch skipKind {
		case convSkipNone:
		case convSkipUnchanged:
			unchanged++
			continue
		case convSkipDiverged:
			diverged = append(diverged, f.destRel)
			continue
		}
		remaining -= written
		staged.bytes += written
		staged.items = append(staged.items, stagedFile{tmpRel: tmpRel, destRel: f.destRel})
		findings.Findings = append(findings.Findings, fileFindings...)
	}
	return staged, createdDirs, findings, unchanged, diverged, nil
}

type convSkipKind int

const (
	convSkipNone convSkipKind = iota
	convSkipUnchanged
	convSkipDiverged
)

func downloadAndCheckConversationFile(sc *sftp.Client, root *os.Root, f remoteConvFile, remaining int64, opt PullConversationOptions, createdDirs *[]string) (string, int64, []review.Finding, convSkipKind, error) {
	rf, err := sc.Open(f.remotePath)
	if err != nil {
		return "", 0, nil, convSkipNone, fmt.Errorf("read %s from session: %w", f.remotePath, err)
	}
	defer rf.Close()

	dir := path.Dir(f.destRel)
	if dir != "." {
		if err := mkdirAllNoSymlink(root, dir, createdDirs); err != nil {
			return "", 0, nil, convSkipNone, err
		}
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpRel := path.Join(dir, ".conv-tmp-"+hex.EncodeToString(rnd[:]))
	if dir == "." {
		tmpRel = ".conv-tmp-" + hex.EncodeToString(rnd[:])
	}
	out, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, nil, convSkipNone, fmt.Errorf("create temp conversation file %s: %w", f.destRel, err)
	}
	rmTmp := func() {
		_ = out.Close()
		_ = root.Remove(tmpRel)
	}

	findings, written, rerr := copyAndReviewConvStream(context.Background(), out, rf, f.destRel, remaining, opt.Secrets)
	if rerr != nil {
		rmTmp()
		if errors.Is(rerr, errCopyTooBig) {
			return "", 0, nil, convSkipNone, copyTooBigError(written, opt.MaxBytes)
		}
		return "", 0, nil, convSkipNone, rerr
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return "", 0, nil, convSkipNone, fmt.Errorf("close temp conversation file %s: %w", f.destRel, err)
	}

	skip, cerr := classifyLocalConvOverlap(root, f.destRel, tmpRel, written, opt.Force)
	if cerr != nil {
		_ = root.Remove(tmpRel)
		return "", 0, nil, convSkipNone, cerr
	}
	if skip != convSkipNone {
		_ = root.Remove(tmpRel)
		return "", 0, nil, skip, nil
	}
	return tmpRel, written, findings, convSkipNone, nil
}

func classifyLocalConvOverlap(root *os.Root, destRel, tmpRel string, newSize int64, force bool) (convSkipKind, error) {
	st, err := root.Lstat(destRel)
	if errors.Is(err, fs.ErrNotExist) {
		return convSkipNone, nil
	}
	if err != nil {
		return convSkipNone, fmt.Errorf("inspect local conversation %s: %w", destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, &UserError{
			Msg:  fmt.Sprintf("refused local conversation target %s: it is not a regular file", CleanPath(destRel)),
			Hint: "Remove the symbolic link or conflicting entry on your laptop first.",
			Code: "cp_path",
			Kind: KindRefused,
		}
	}
	equal, isPrefix, err := compareRootFiles(root, destRel, tmpRel)
	if err != nil {
		return convSkipNone, err
	}
	if equal {
		return convSkipUnchanged, nil
	}
	if force || isPrefix || !strings.HasSuffix(strings.ToLower(destRel), ".jsonl") {
		return convSkipNone, nil
	}
	if st.Size() > 0 && newSize >= 0 {
		return convSkipDiverged, nil
	}
	return convSkipNone, nil
}

func compareRootFiles(root *os.Root, localRel, remoteTmpRel string) (equal, localIsPrefix bool, err error) {
	lf, err := root.Open(localRel)
	if err != nil {
		return false, false, fmt.Errorf("open local %s: %w", localRel, err)
	}
	defer lf.Close()
	rf, err := root.Open(remoteTmpRel)
	if err != nil {
		return false, false, fmt.Errorf("open staged %s: %w", remoteTmpRel, err)
	}
	defer rf.Close()

	lbuf := make([]byte, 32<<10)
	rbuf := make([]byte, 32<<10)
	for {
		ln, lerr := io.ReadFull(lf, lbuf)
		if lerr != nil && !errors.Is(lerr, io.EOF) && !errors.Is(lerr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read local %s: %w", localRel, lerr)
		}
		if ln == 0 {
			rn, rerr := rf.Read(rbuf[:1])
			if rn == 0 && errors.Is(rerr, io.EOF) {
				return true, true, nil
			}
			return false, true, nil
		}
		rn, rerr := io.ReadFull(rf, rbuf[:ln])
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read staged %s: %w", remoteTmpRel, rerr)
		}
		if rn < ln || !bytes.Equal(lbuf[:ln], rbuf[:rn]) {
			return false, false, nil
		}
	}
}

func isRemoteConvUpdated(sc *sftp.Client, root *os.Root, rf remoteConvFile) bool {
	if root == nil {
		return true
	}
	st, err := root.Lstat(rf.destRel)
	if err != nil {
		return true
	}
	if st.Size() != rf.size {
		return true
	}
	if !rf.modTime.After(st.ModTime().Add(time.Second)) {
		return false
	}
	same, err := remoteMatchesLocalFile(sc, root, rf.remotePath, rf.destRel)
	if err != nil {
		return true
	}
	return !same
}

func remoteMatchesLocalFile(sc *sftp.Client, root *os.Root, remotePath, localRel string) (bool, error) {
	lf, err := root.Open(localRel)
	if err != nil {
		return false, fmt.Errorf("open local %s: %w", localRel, err)
	}
	defer lf.Close()
	rf, err := sc.Open(remotePath)
	if err != nil {
		return false, fmt.Errorf("open remote %s: %w", remotePath, err)
	}
	defer rf.Close()

	lbuf := make([]byte, 32<<10)
	rbuf := make([]byte, 32<<10)
	for {
		ln, lerr := io.ReadFull(lf, lbuf)
		if lerr != nil && !errors.Is(lerr, io.EOF) && !errors.Is(lerr, io.ErrUnexpectedEOF) {
			return false, fmt.Errorf("read local %s: %w", localRel, lerr)
		}
		if ln == 0 {
			rn, rerr := rf.Read(rbuf[:1])
			return rn == 0 && errors.Is(rerr, io.EOF), nil
		}
		rn, rerr := io.ReadFull(rf, rbuf[:ln])
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			return false, fmt.Errorf("read remote %s: %w", remotePath, rerr)
		}
		if rn != ln || !bytes.Equal(lbuf[:ln], rbuf[:rn]) {
			return false, nil
		}
	}
}

func resolveConversationHome(homeDir string) string {
	if homeDir != "" {
		return homeDir
	}
	h, _ := os.UserHomeDir()
	return h
}

func tildeTarget(homeDir, rel string) string {
	if rel == "" {
		return tildePath(homeDir)
	}
	return "~/" + strings.TrimPrefix(rel, "/")
}

func handleConvFlagged(res review.Result, opt PullConversationOptions) error {
	if opt.ConfirmFlagged != nil {
		ok, err := opt.ConfirmFlagged(res)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return &UserError{
		Msg:  "the session conversation holds flagged content: " + CleanLine(res.Summary()),
		Hint: "Inspect the session before pulling, or pass --allow-flagged.",
		Code: "cp_flagged",
		Kind: KindRefused,
	}
}
