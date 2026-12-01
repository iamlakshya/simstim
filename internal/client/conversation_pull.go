package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/client/review"
)

// beforeCommitConvHook runs right before each staged conversation file is
// committed during PullSessionConversationOn. Nil in production; tests use it
// to simulate a concurrent local write or creation.
var beforeCommitConvHook func(destRel string)

var convPullMu sync.Mutex

// ConversationProbe summarizes remote conversation files available to bring
// back from a session to this laptop (decision 0067).
type ConversationProbe struct {
	AgentKind   string
	LocalTarget string // tilde-friendly destination folder for display
	TotalFiles  int
	NewFiles    int
	NewBytes    int64
}

// ProbeConversationOptions controls ProbeSessionConversationWithOptions and
// ProbeSessionConversationOnWithOptions.
type ProbeConversationOptions struct {
	HomeDir    string
	MaxBytes   int64
	MaxEntries int
}

// PullConversationOptions controls PullSessionConversation.
type PullConversationOptions struct {
	HomeDir        string
	Force          bool
	AllowFlagged   bool
	MaxBytes       int64
	MaxEntries     int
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
	return ProbeSessionConversationWithOptions(ctx, h, s, localProjectDir, ProbeConversationOptions{HomeDir: homeDir})
}

// ProbeSessionConversationWithOptions probes remote conversation files using
// the copy limits and home folder specified in opt.
func ProbeSessionConversationWithOptions(ctx context.Context, h Host, s *Session, localProjectDir string, opt ProbeConversationOptions) (ConversationProbe, error) {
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
	return ProbeSessionConversationOnWithOptions(sc, s, localProjectDir, opt)
}

// ProbeSessionConversationOn probes remote conversation files over an open SFTP client.
func ProbeSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir, homeDir string) (ConversationProbe, error) {
	return ProbeSessionConversationOnWithOptions(sc, s, localProjectDir, ProbeConversationOptions{HomeDir: homeDir})
}

// ProbeSessionConversationOnWithOptions probes remote conversation files over
// an open SFTP client using the copy limits and home folder specified in opt.
func ProbeSessionConversationOnWithOptions(sc *sftp.Client, s *Session, localProjectDir string, opt ProbeConversationOptions) (ConversationProbe, error) {
	if s == nil {
		return ConversationProbe{}, nil
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		return ConversationProbe{}, nil
	}
	homeDir := resolveConversationHome(opt.HomeDir)
	if homeDir == "" {
		return ConversationProbe{}, nil
	}
	maxBytes := opt.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	maxEntries := opt.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultCPMaxEntries
	}
	files, targetDir, _, err := listRemoteConversationFiles(sc, s, agent, localProjectDir, maxBytes, maxEntries)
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
	return pullSessionConversationOn(ctx, sc, s, localProjectDir, opt)
}

// PullSessionConversationOn copies remote conversation files over an open SFTP
// client into the laptop's home folder inside os.Root without following
// symlinks, checking path safety, case collisions, caps, gateway sentinels and
// known secrets, and preserving diverged local transcripts unless Force is set.
func PullSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	return pullSessionConversationOn(context.Background(), sc, s, localProjectDir, opt)
}

func pullSessionConversationOn(ctx context.Context, sc *sftp.Client, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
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
	maxEntries := opt.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultCPMaxEntries
	}
	opt.MaxEntries = maxEntries

	files, targetDir, skipped, err := listRemoteConversationFiles(sc, s, agent, localProjectDir, maxBytes, maxEntries)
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

	staged, createdDirs, findings, unchanged, diverged, err := stageRemoteConversations(ctx, sc, root, files, maxBytes, opt)
	if err != nil {
		return PullConversationResult{}, err
	}
	cleanup := func() { cleanupStagedConv(root, staged.items, createdDirs) }

	if findings.Flagged() && !opt.AllowFlagged {
		if err := handleConvFlagged(findings, opt); err != nil {
			cleanup()
			return PullConversationResult{}, err
		}
	}
	installed, installedBytes, addUnchanged, addDiverged, err := commitStagedConversations(ctx, root, homeDir, targetDir, staged.items, createdDirs, opt.Force)
	if err != nil {
		cleanup()
		return PullConversationResult{}, err
	}
	if installed == 0 {
		cleanupEmptyDirs(root, createdDirs)
	}
	res.Files = installed
	res.Bytes = installedBytes
	res.Unchanged = unchanged + addUnchanged
	res.Diverged = append(diverged, addDiverged...)
	return res, nil
}

type convLocalSnapshot struct {
	existed bool
	size    int64
	modTime time.Time
	sum     [sha256.Size]byte
}

type stagedConvFile struct {
	stagedFile
	written int64
	snap    convLocalSnapshot
}

type stagedConversations struct {
	items []stagedConvFile
	bytes int64
}

func cleanupStagedConv(root *os.Root, items []stagedConvFile, createdDirs []string) {
	for _, s := range items {
		_ = root.Remove(s.tmpRel)
	}
	cleanupEmptyDirs(root, createdDirs)
}

func cleanupEmptyDirs(root *os.Root, createdDirs []string) {
	for i := len(createdDirs) - 1; i >= 0; i-- {
		_ = root.Remove(createdDirs[i])
	}
}

func lockConvPullTarget(ctx context.Context, homeDir, targetDir string) (func(), error) {
	convPullMu.Lock()
	stateDir := storeFromContext(ctx).StateDir()
	if stateDir == "" {
		return func() { convPullMu.Unlock() }, nil
	}
	lockDir := filepath.Join(stateDir, "locks")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		convPullMu.Unlock()
		return nil, fmt.Errorf("create conversation lock folder: %w", err)
	}
	h := sha256.Sum256([]byte(filepath.Clean(homeDir) + "\x00" + targetDir))
	lp := filepath.Join(lockDir, "conv-"+hex.EncodeToString(h[:8])+".lock")
	unlock, err := lockPathContext(ctx, lp, 5*time.Second, true)
	if err != nil {
		convPullMu.Unlock()
		return nil, err
	}
	return func() {
		unlock()
		convPullMu.Unlock()
	}, nil
}

func commitStagedConversations(ctx context.Context, root *os.Root, homeDir, targetDir string, items []stagedConvFile, _ []string, force bool) (installed int, installedBytes int64, unchanged int, diverged []string, err error) {
	if len(items) == 0 {
		return 0, 0, 0, nil, nil
	}
	if !force {
		unlock, lerr := lockConvPullTarget(ctx, homeDir, targetDir)
		if lerr != nil {
			return 0, 0, 0, nil, lerr
		}
		defer unlock()
	}
	for _, st := range items {
		if beforeCommitConvHook != nil {
			beforeCommitConvHook(st.destRel)
		}
		if force {
			if rerr := root.Rename(st.tmpRel, st.destRel); rerr != nil {
				return installed, installedBytes, unchanged, diverged, fmt.Errorf("install conversation %s: %w", st.destRel, rerr)
			}
			installed++
			installedBytes += st.written
			continue
		}
		outcome, cerr := commitOneConvNoForce(root, st)
		if cerr != nil {
			return installed, installedBytes, unchanged, diverged, cerr
		}
		switch outcome {
		case convSkipNone:
			installed++
			installedBytes += st.written
		case convSkipUnchanged:
			unchanged++
		case convSkipDiverged:
			diverged = append(diverged, st.destRel)
		}
	}
	return installed, installedBytes, unchanged, diverged, nil
}

func commitOneConvNoForce(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	if !item.snap.existed {
		return linkOrSkipConcurrentConv(root, item)
	}
	st, err := root.Lstat(item.destRel)
	if errors.Is(err, fs.ErrNotExist) {
		return linkOrSkipConcurrentConv(root, item)
	}
	if err != nil {
		return convSkipNone, fmt.Errorf("inspect local conversation %s: %w", item.destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convNotRegularError(item.destRel)
	}
	curSum, err := hashRootFile(root, item.destRel)
	if err != nil {
		return convSkipNone, err
	}
	if st.Size() != item.snap.size || !st.ModTime().Equal(item.snap.modTime) || curSum != item.snap.sum {
		return classifyConcurrentConvChange(root, item)
	}
	if err := root.Rename(item.tmpRel, item.destRel); err != nil {
		return convSkipNone, fmt.Errorf("install conversation %s: %w", item.destRel, err)
	}
	return convSkipNone, nil
}

func linkOrSkipConcurrentConv(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	err := root.Link(item.tmpRel, item.destRel)
	if err == nil {
		_ = root.Remove(item.tmpRel)
		return convSkipNone, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return convSkipNone, fmt.Errorf("install conversation %s: %w", item.destRel, err)
	}
	return classifyConcurrentConvChange(root, item)
}

func classifyConcurrentConvChange(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	st, err := root.Lstat(item.destRel)
	if err != nil {
		return convSkipNone, fmt.Errorf("inspect local conversation %s: %w", item.destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convNotRegularError(item.destRel)
	}
	equal, _, err := compareRootFiles(root, item.destRel, item.tmpRel)
	if err != nil {
		return convSkipNone, err
	}
	_ = root.Remove(item.tmpRel)
	if equal {
		return convSkipUnchanged, nil
	}
	return convSkipDiverged, nil
}

func convNotRegularError(destRel string) error {
	return &UserError{
		Msg:  fmt.Sprintf("refused local conversation target %s: it is not a regular file", CleanPath(destRel)),
		Hint: "Remove the symbolic link or conflicting entry on your laptop first.",
		Code: "cp_path",
		Kind: KindRefused,
	}
}

func hashRootFile(root *os.Root, rel string) ([sha256.Size]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("open local %s: %w", rel, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("hash local %s: %w", rel, err)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func stageRemoteConversations(ctx context.Context, sc *sftp.Client, root *os.Root, files []remoteConvFile, maxBytes int64, opt PullConversationOptions) (stagedConversations, []string, review.Result, int, []string, error) {
	var staged stagedConversations
	var createdDirs []string
	var findings review.Result
	var diverged []string
	var unchanged int
	cleanup := func() { cleanupStagedConv(root, staged.items, createdDirs) }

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
		item, fileFindings, skipKind, werr := downloadAndCheckConversationFile(ctx, sc, root, f, remaining, opt, &createdDirs)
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
		remaining -= item.written
		staged.bytes += item.written
		staged.items = append(staged.items, item)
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

func downloadAndCheckConversationFile(ctx context.Context, sc *sftp.Client, root *os.Root, f remoteConvFile, remaining int64, opt PullConversationOptions, createdDirs *[]string) (stagedConvFile, []review.Finding, convSkipKind, error) {
	rf, err := sc.Open(f.remotePath)
	if err != nil {
		return stagedConvFile{}, nil, convSkipNone, fmt.Errorf("read %s from session: %w", f.remotePath, err)
	}
	defer rf.Close()

	dir := path.Dir(f.destRel)
	if dir != "." {
		if err := mkdirAllNoSymlink(root, dir, createdDirs); err != nil {
			return stagedConvFile{}, nil, convSkipNone, err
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
		return stagedConvFile{}, nil, convSkipNone, fmt.Errorf("create temp conversation file %s: %w", f.destRel, err)
	}
	rmTmp := func() {
		_ = out.Close()
		_ = root.Remove(tmpRel)
	}

	findings, written, rerr := copyAndReviewConvStream(ctx, out, rf, f.destRel, remaining, opt.Secrets)
	if rerr != nil {
		rmTmp()
		if errors.Is(rerr, errCopyTooBig) {
			return stagedConvFile{}, nil, convSkipNone, copyTooBigError(written, opt.MaxBytes)
		}
		return stagedConvFile{}, nil, convSkipNone, rerr
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return stagedConvFile{}, nil, convSkipNone, fmt.Errorf("close temp conversation file %s: %w", f.destRel, err)
	}

	skip, snap, cerr := classifyLocalConvOverlap(root, f.destRel, tmpRel, written, opt.Force)
	if cerr != nil {
		_ = root.Remove(tmpRel)
		return stagedConvFile{}, nil, convSkipNone, cerr
	}
	if skip != convSkipNone {
		_ = root.Remove(tmpRel)
		return stagedConvFile{}, nil, skip, nil
	}
	item := stagedConvFile{
		stagedFile: stagedFile{tmpRel: tmpRel, destRel: f.destRel},
		written:    written,
		snap:       snap,
	}
	return item, findings, convSkipNone, nil
}

func classifyLocalConvOverlap(root *os.Root, destRel, tmpRel string, newSize int64, force bool) (convSkipKind, convLocalSnapshot, error) {
	st, err := root.Lstat(destRel)
	if errors.Is(err, fs.ErrNotExist) {
		return convSkipNone, convLocalSnapshot{}, nil
	}
	if err != nil {
		return convSkipNone, convLocalSnapshot{}, fmt.Errorf("inspect local conversation %s: %w", destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convLocalSnapshot{}, convNotRegularError(destRel)
	}
	equal, isPrefix, err := compareRootFiles(root, destRel, tmpRel)
	if err != nil {
		return convSkipNone, convLocalSnapshot{}, err
	}
	if equal {
		return convSkipUnchanged, convLocalSnapshot{}, nil
	}
	var snap convLocalSnapshot
	if !force {
		sum, herr := hashRootFile(root, destRel)
		if herr != nil {
			return convSkipNone, convLocalSnapshot{}, herr
		}
		snap = convLocalSnapshot{
			existed: true,
			size:    st.Size(),
			modTime: st.ModTime(),
			sum:     sum,
		}
	}
	if force || isPrefix || !strings.HasSuffix(strings.ToLower(destRel), ".jsonl") {
		return convSkipNone, snap, nil
	}
	if st.Size() > 0 && newSize >= 0 {
		return convSkipDiverged, convLocalSnapshot{}, nil
	}
	return convSkipNone, snap, nil
}

// compareReaders compares a against b in streaming chunks, reporting whether
// they are byte-identical (equal) and whether a is a prefix of b (aIsPrefix).
func compareReaders(a, b io.Reader, aLabel, bLabel string) (equal, aIsPrefix bool, err error) {
	abuf := make([]byte, 32<<10)
	bbuf := make([]byte, 32<<10)
	for {
		an, aerr := io.ReadFull(a, abuf)
		if aerr != nil && !errors.Is(aerr, io.EOF) && !errors.Is(aerr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read %s: %w", aLabel, aerr)
		}
		if an == 0 {
			bn, berr := io.ReadFull(b, bbuf[:1])
			if bn == 0 && errors.Is(berr, io.EOF) {
				return true, true, nil
			}
			if bn == 1 {
				return false, true, nil
			}
			return false, false, fmt.Errorf("read %s: %w", bLabel, berr)
		}
		bn, berr := io.ReadFull(b, bbuf[:an])
		if berr != nil && !errors.Is(berr, io.EOF) && !errors.Is(berr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read %s: %w", bLabel, berr)
		}
		if bn < an || !bytes.Equal(abuf[:an], bbuf[:bn]) {
			return false, false, nil
		}
	}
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
	return compareReaders(lf, rf, "local "+localRel, "staged "+remoteTmpRel)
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
	equal, _, err := compareReaders(lf, rf, "local "+localRel, "remote "+remotePath)
	return equal, err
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
