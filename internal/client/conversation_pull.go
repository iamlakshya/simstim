package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	// TransferTimeout, when positive, bounds remote SFTP opening, listing, and
	// staging without timing out interactive flagged-content prompts or local
	// commits.
	TransferTimeout time.Duration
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
	stopCancel := context.AfterFunc(ctx, func() { _ = closer.Close() })
	defer stopCancel()
	probe, err := ProbeSessionConversationOnContext(ctx, sc, s, localProjectDir, opt)
	if err != nil && ctx.Err() != nil {
		return ConversationProbe{}, ctx.Err()
	}
	return probe, err
}

// ProbeSessionConversationOn probes remote conversation files over an open SFTP client.
func ProbeSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir, homeDir string) (ConversationProbe, error) {
	return ProbeSessionConversationOnWithOptions(sc, s, localProjectDir, ProbeConversationOptions{HomeDir: homeDir})
}

// ProbeSessionConversationOnWithOptions probes remote conversation files over
// an open SFTP client using the copy limits and home folder specified in opt.
func ProbeSessionConversationOnWithOptions(sc *sftp.Client, s *Session, localProjectDir string, opt ProbeConversationOptions) (ConversationProbe, error) {
	return ProbeSessionConversationOnContext(context.Background(), sc, s, localProjectDir, opt)
}

// ProbeSessionConversationOnContext behaves like
// ProbeSessionConversationOnWithOptions while honouring ctx cancellation.
func ProbeSessionConversationOnContext(ctx context.Context, sc *sftp.Client, s *Session, localProjectDir string, opt ProbeConversationOptions) (ConversationProbe, error) {
	if err := ctx.Err(); err != nil {
		return ConversationProbe{}, err
	}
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
	files, targetDir, _, err := listRemoteConversationFiles(ctx, sc, s, agent, localProjectDir, maxBytes, maxEntries)
	if err != nil {
		if ctx.Err() != nil {
			return ConversationProbe{}, ctx.Err()
		}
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
		if err := ctx.Err(); err != nil {
			return ConversationProbe{}, err
		}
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
	openCtx := ctx
	var openCancel context.CancelFunc
	if opt.TransferTimeout > 0 {
		openCtx, openCancel = context.WithTimeout(ctx, opt.TransferTimeout)
	}
	sc, closer, err := OpenSessionSFTPForRead(openCtx, h, s)
	if openCancel != nil {
		openCancel()
	}
	if err != nil {
		return PullConversationResult{}, err
	}
	defer closer.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = closer.Close() })
	defer stopCancel()
	res, err := pullSessionConversationOn(ctx, sc, closer, s, localProjectDir, opt)
	if err != nil && ctx.Err() != nil {
		return PullConversationResult{}, ctx.Err()
	}
	return res, err
}

// PullSessionConversationOn copies remote conversation files over an open SFTP
// client into the laptop's home folder inside os.Root without following
// symlinks, checking path safety, case collisions, caps, gateway sentinels and
// known secrets, and preserving diverged local transcripts unless Force is set.
func PullSessionConversationOn(sc *sftp.Client, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	return PullSessionConversationOnContext(context.Background(), sc, s, localProjectDir, opt)
}

// PullSessionConversationOnContext behaves like PullSessionConversationOn
// while honouring ctx for cancellation and Store lookup.
func PullSessionConversationOnContext(ctx context.Context, sc *sftp.Client, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	return pullSessionConversationOn(ctx, sc, nil, s, localProjectDir, opt)
}

// PullSessionConversationOnCloser behaves like PullSessionConversationOnContext
// while closing closer if opt.TransferTimeout expires or ctx cancels during
// remote listing or staging, releasing the timer before interactive prompts and
// local commits.
func PullSessionConversationOnCloser(ctx context.Context, sc *sftp.Client, closer io.Closer, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	return pullSessionConversationOn(ctx, sc, closer, s, localProjectDir, opt)
}

func beginConvStageContext(ctx context.Context, closer io.Closer, timeout time.Duration) (context.Context, func()) {
	stageCtx := ctx
	var stageCancel context.CancelFunc
	if timeout > 0 {
		stageCtx, stageCancel = context.WithTimeout(ctx, timeout)
	}
	var stopStage func() bool
	if closer != nil {
		stopStage = context.AfterFunc(stageCtx, func() { _ = closer.Close() })
	}
	return stageCtx, func() {
		if stopStage != nil {
			stopStage()
			stopStage = nil
		}
		if stageCancel != nil {
			stageCancel()
			stageCancel = nil
		}
	}
}

func pullSessionConversationOn(ctx context.Context, sc *sftp.Client, closer io.Closer, s *Session, localProjectDir string, opt PullConversationOptions) (PullConversationResult, error) {
	if err := ctx.Err(); err != nil {
		if closer != nil {
			_ = closer.Close()
		}
		return PullConversationResult{}, err
	}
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

	stageCtx, releaseStage := beginConvStageContext(ctx, closer, opt.TransferTimeout)
	defer releaseStage()

	files, targetDir, skipped, err := listRemoteConversationFiles(stageCtx, sc, s, agent, localProjectDir, maxBytes, maxEntries)
	if err != nil {
		if stageCtx.Err() != nil {
			return PullConversationResult{}, stageCtx.Err()
		}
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

	staged, createdDirs, findings, unchanged, diverged, err := stageRemoteConversations(stageCtx, sc, root, files, maxBytes, opt)
	if err != nil {
		if stageCtx.Err() != nil {
			return PullConversationResult{}, stageCtx.Err()
		}
		return PullConversationResult{}, err
	}
	// Release the remote transfer deadline before interactive review prompts
	// and final local commits so user think time never triggers a timeout.
	releaseStage()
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
	diverged = append(diverged, addDiverged...)
	res.Diverged = diverged
	return res, nil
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
		if err := ctx.Err(); err != nil {
			cleanup()
			return stagedConversations{}, nil, review.Result{}, 0, nil, err
		}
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
			if errors.Is(werr, errCopyTooBig) {
				return stagedConversations{}, nil, review.Result{}, 0, nil, copyTooBigError(staged.bytes+item.written, opt.MaxBytes)
			}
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
			return stagedConvFile{written: written}, nil, convSkipNone, errCopyTooBig
		}
		return stagedConvFile{}, nil, convSkipNone, rerr
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return stagedConvFile{}, nil, convSkipNone, fmt.Errorf("close temp conversation file %s: %w", f.destRel, err)
	}

	skip, snap, cerr := classifyLocalConvOverlap(ctx, root, f.destRel, tmpRel, written, opt.MaxBytes, opt.Force)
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
