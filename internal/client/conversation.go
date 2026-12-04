package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// ConversationFile describes one local conversation file collected for a
// project to upload into the session's persisted StateDirs (decision 0067).
type ConversationFile struct {
	SrcRel      string // relative path under HomeDir on the laptop
	DestRel     string // relative path under guest HOME (inside agent StateDirs)
	Size        int64
	snapshotRel string // private snapshot filename under PreparedConversation.snapshotDir
}

// ConversationFinding records one potential secret detected inside a local
// conversation transcript. It names only the file and finding kind, never any
// secret value.
type ConversationFinding struct {
	Path string
	Kind string
}

// PreparedConversation holds a project's local conversation files ready to be
// carried into a new session with `run --continue` (decision 0067).
type PreparedConversation struct {
	AgentKind   string
	HomeDir     string
	ProjectDir  string
	GuestCwd    string
	Files       []ConversationFile
	TotalBytes  int64
	Skipped     []string
	Findings    []ConversationFinding
	snapshotDir string
}

// Cleanup removes the private transcript snapshot directory created during
// CollectProjectConversations.
func (p *PreparedConversation) Cleanup() {
	if p == nil || p.snapshotDir == "" {
		return
	}
	_ = os.RemoveAll(p.snapshotDir)
	p.snapshotDir = ""
}

// FindingSummary formats a concise summary of detected secrets without values.
func (p *PreparedConversation) FindingSummary() string {
	if p == nil || len(p.Findings) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var parts []string
	for _, f := range p.Findings {
		label := CleanPath(f.Path) + " (" + f.Kind + ")"
		if !seen[label] {
			seen[label] = true
			parts = append(parts, label)
		}
	}
	return strings.Join(parts, ", ")
}

// CheckProjectConversations validates that local conversation files exist for
// agentKind and projectDir within path and size limits without scanning file
// contents, so callers can fail fast before dialling SSH while scanning
// transcript bytes only once during PrepareMirrorFolderWithOptions.
func CheckProjectConversations(homeDir, projectDir, guestCwd, agentKind string, maxBytes int64) error {
	_, err := collectProjectConversations(context.Background(), homeDir, projectDir, guestCwd, agentKind, maxBytes, nil, false)
	return err
}

// CollectProjectConversations finds local conversation files for agentKind and
// projectDir under homeDir according to the agent table's Conversations spec.
// It enforces os.OpenRoot(homeDir), paste-guard path checks, size/entry caps,
// and scans transcripts for pasted secrets (decision 0067).
func CollectProjectConversations(homeDir, projectDir, guestCwd, agentKind string, maxBytes int64, secrets map[string]string) (*PreparedConversation, error) {
	return CollectProjectConversationsContext(context.Background(), homeDir, projectDir, guestCwd, agentKind, maxBytes, secrets)
}

// CollectProjectConversationsContext behaves like CollectProjectConversations
// while honouring ctx cancellation during collection and secret scanning.
func CollectProjectConversationsContext(ctx context.Context, homeDir, projectDir, guestCwd, agentKind string, maxBytes int64, secrets map[string]string) (*PreparedConversation, error) {
	return collectProjectConversations(ctx, homeDir, projectDir, guestCwd, agentKind, maxBytes, secrets, true)
}

func collectProjectConversations(ctx context.Context, homeDir, projectDir, guestCwd, agentKind string, maxBytes int64, secrets map[string]string, scanSecrets bool) (*PreparedConversation, error) {
	return collectProjectConversationsForHome(ctx, homeDir, false, projectDir, guestCwd, agentKind, maxBytes, secrets, scanSecrets)
}

func collectProjectConversationsForHome(ctx context.Context, homeDir string, explicitHome bool, projectDir, guestCwd, agentKind string, maxBytes int64, secrets map[string]string, scanSecrets bool) (*PreparedConversation, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	agent, ok := agents.Find(agentKind)
	if !ok || !agent.SupportsContinueConversation() {
		hint := fmt.Sprintf("Use an agent with --continue support (%s).", strings.Join(agents.ConversationKinds(), ", "))
		if ok {
			hint = fmt.Sprintf("Run %s run %s for a fresh session, or use an agent with --continue support (%s).", brand.Name, agent.Kind, strings.Join(agents.ConversationKinds(), ", "))
		}
		return nil, &UserError{
			Msg:  agentKind + " does not support carrying local conversations with --continue",
			Hint: hint,
			Code: "continue_unsupported",
			Kind: KindUsage,
		}
	}
	if homeDir == "" && !explicitHome {
		homeDir, _ = os.UserHomeDir()
	}
	if homeDir == "" {
		return nil, &UserError{
			Msg:  "cannot locate your home folder for --continue",
			Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, agent.Kind),
			Code: "conversation_not_found",
			Kind: KindNotFound,
		}
	}
	spec := agent.Conversations
	baseDir, perr := api.CheckMirrorHomeRelPath(spec.Dir)
	if perr != nil || !slices.Contains(agent.StateDirs, baseDir) {
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s conversation folder %q is not an allowed state folder", agent.Kind, spec.Dir),
			Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, agent.Kind),
			Code: "continue_unsupported",
			Kind: KindUsage,
		}
	}

	if guestCwd == "" {
		guestCwd = filepath.ToSlash(filepath.Clean(projectDir))
	}
	root, err := os.OpenRoot(homeDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, conversationNotFoundError(agent.Kind, projectDir)
		}
		return nil, fmt.Errorf("open home folder %s: %w", CleanPath(homeDir), err)
	}
	defer root.Close()
	base, err := openConversationHomeBase(homeDir)
	if err != nil {
		return nil, err
	}
	defer base.Close()

	c := &convCollector{
		homeDir:    homeDir,
		agent:      agent,
		baseDir:    baseDir,
		maxBytes:   maxBytes,
		maxEntries: DefaultCPMaxEntries,
		root:       root,
		base:       base,
	}
	candidates := candidateProjectPaths(projectDir, guestCwd)
	switch spec.Layout {
	case agents.ConversationLayoutSlugDir:
		if err := c.collectSlugDir(ctx, candidates, guestCwd); err != nil {
			return nil, err
		}
	case agents.ConversationLayoutJSONLCWD:
		if err := c.collectJSONLCWD(ctx, candidates, spec.FileSuffix); err != nil {
			return nil, err
		}
	default:
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s uses unsupported conversation layout %q", agent.Kind, spec.Layout),
			Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, agent.Kind),
			Code: "continue_unsupported",
			Kind: KindUsage,
		}
	}
	if len(c.files) == 0 {
		return nil, conversationNotFoundError(agent.Kind, projectDir)
	}
	sort.Slice(c.files, func(i, j int) bool { return c.files[i].DestRel < c.files[j].DestRel })

	var findings []ConversationFinding
	var snapshotDir string
	totalBytes := c.totalBytes
	if scanSecrets {
		findings, snapshotDir, totalBytes, err = scanConversationSecrets(ctx, base, c.files, maxBytes, agent.Kind, secrets)
		if err != nil {
			return nil, err
		}
	}
	return &PreparedConversation{
		AgentKind:   agent.Kind,
		HomeDir:     homeDir,
		ProjectDir:  projectDir,
		GuestCwd:    guestCwd,
		Files:       c.files,
		TotalBytes:  totalBytes,
		Skipped:     c.skipped,
		Findings:    findings,
		snapshotDir: snapshotDir,
	}, nil
}

func conversationNotFoundError(agentKind, projectDir string) error {
	return &UserError{
		Msg:  fmt.Sprintf("no local %s conversation found for %s", agentKind, CleanPath(projectDir)),
		Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, agentKind),
		Code: "conversation_not_found",
		Kind: KindNotFound,
	}
}

func candidateProjectPaths(projectDir, guestCwd string) []string {
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.ToSlash(filepath.Clean(p))
		if clean != "" && clean != "." && !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	add(guestCwd)
	add(projectDir)
	if abs, err := filepath.Abs(projectDir); err == nil {
		add(abs)
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			add(real)
		}
	}
	return out
}

const (
	defaultWalkMaxDepth      = 64
	defaultMaxSkippedEntries = 256
	localReadDirBatchSize    = 256
)

type convCollector struct {
	homeDir       string
	agent         agents.Agent
	baseDir       string
	maxBytes      int64
	maxEntries    int
	visited       int
	root          *os.Root
	base          *checkedBaseDir
	files         []ConversationFile
	totalBytes    int64
	skipped       []string
	skippedCapped bool
}

func (c *convCollector) addSkipped(note string) {
	if len(c.skipped) < defaultMaxSkippedEntries {
		c.skipped = append(c.skipped, note)
		return
	}
	if !c.skippedCapped {
		c.skippedCapped = true
		c.skipped = append(c.skipped, "... (additional skipped entries omitted)")
	}
}

func (c *convCollector) recordVisit(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	c.visited++
	if c.visited > c.maxEntries {
		return &UserError{
			Msg:  fmt.Sprintf("local %s conversation holds more than %d entries", c.agent.Kind, c.maxEntries),
			Hint: fmt.Sprintf("Archive older transcripts or start a fresh session with %s run %s.", brand.Name, c.agent.Kind),
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	return nil
}

func (c *convCollector) checkDepth(depth int) error {
	if depth > defaultWalkMaxDepth {
		return &UserError{
			Msg:  fmt.Sprintf("local %s conversation folders exceed maximum depth (%d)", c.agent.Kind, defaultWalkMaxDepth),
			Hint: fmt.Sprintf("Archive older transcripts or start a fresh session with %s run %s.", brand.Name, c.agent.Kind),
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	return nil
}

func (c *convCollector) collectSlugDir(ctx context.Context, candidates []string, guestCwd string) error {
	targetSlug := agents.ConversationSlug(guestCwd)
	if targetSlug == "" {
		return nil
	}
	srcSlug := ""
	for _, cand := range candidates {
		slug := agents.ConversationSlug(cand)
		if slug == "" {
			continue
		}
		rel := path.Join(c.baseDir, slug)
		fi, err := c.root.Lstat(rel)
		if err == nil && fi.Mode()&fs.ModeSymlink == 0 && fi.IsDir() {
			srcSlug = slug
			break
		}
	}
	if srcSlug == "" {
		return nil
	}
	return c.walkSubtree(ctx, path.Join(c.baseDir, srcSlug), path.Join(c.baseDir, targetSlug), 0)
}

func forEachRootDirEntry(root *os.Root, dir string, fn func(fs.DirEntry) error) error {
	return forEachRootDirEntryIn(root, dir, "read conversation folder", fn)
}

func forEachRootDirEntryIn(root *os.Root, dir, errPrefix string, fn func(fs.DirEntry) error) error {
	f, err := root.Open(dir)
	if err != nil {
		return fmt.Errorf("%s %s: %w", errPrefix, dir, err)
	}
	defer f.Close()
	for {
		batch, rerr := f.ReadDir(localReadDirBatchSize)
		for _, e := range batch {
			if err := fn(e); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return fmt.Errorf("%s %s: %w", errPrefix, dir, rerr)
		}
	}
}

func (c *convCollector) walkSubtree(ctx context.Context, srcDir, dstDir string, depth int) error {
	if err := c.checkDepth(depth); err != nil {
		return err
	}
	return forEachRootDirEntry(c.root, srcDir, func(e fs.DirEntry) error {
		if err := c.recordVisit(ctx); err != nil {
			return err
		}
		name := e.Name()
		childSrc := srcDir + "/" + name
		childDst := dstDir + "/" + name
		fi, err := c.root.Lstat(childSrc)
		if err != nil {
			return nil //nolint:nilerr // vanished or unreadable entry is skipped during walk
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			c.addSkipped(childSrc + " (symbolic link)")
			return nil
		}
		fullLocal := filepath.Join(c.homeDir, filepath.FromSlash(childSrc))
		if why := checkSensitiveLocalPathInHome(fullLocal, c.homeDir, true); why != "" {
			return &UserError{
				Msg:  fmt.Sprintf("refused to carry conversation file %s: %s", CleanPath(childSrc), why),
				Hint: "Remove private files from the agent's project folder before using --continue.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		if fi.IsDir() {
			return c.walkSubtree(ctx, childSrc, childDst, depth+1)
		}
		if !fi.Mode().IsRegular() {
			c.addSkipped(childSrc + " (special file)")
			return nil
		}
		return c.addFile(childSrc, childDst, fi.Size())
	})
}

func (c *convCollector) collectJSONLCWD(ctx context.Context, candidates []string, suffix string) error {
	fi, err := c.root.Lstat(c.baseDir)
	if err != nil || fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return nil //nolint:nilerr // missing or non-directory base folder means no local conversations
	}
	want := make(map[string]bool, len(candidates))
	for _, cand := range candidates {
		want[cand] = true
	}
	return c.walkJSONL(ctx, c.baseDir, suffix, want, 0)
}

func (c *convCollector) walkJSONL(ctx context.Context, dir, suffix string, want map[string]bool, depth int) error {
	if err := c.checkDepth(depth); err != nil {
		return err
	}
	return forEachRootDirEntry(c.root, dir, func(e fs.DirEntry) error {
		if err := c.recordVisit(ctx); err != nil {
			return err
		}
		name := e.Name()
		child := dir + "/" + name
		fi, err := c.root.Lstat(child)
		if err != nil {
			return nil //nolint:nilerr // vanished or unreadable entry is skipped during walk
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			c.addSkipped(child + " (symbolic link)")
			return nil
		}
		if fi.IsDir() {
			return c.walkJSONL(ctx, child, suffix, want, depth+1)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		if suffix != "" && !strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix)) {
			return nil
		}
		matched, err := jsonlMatchesCWD(c.base, child, want)
		if err != nil || !matched {
			return nil //nolint:nilerr // unreadable or non-matching transcript is skipped
		}
		fullLocal := filepath.Join(c.homeDir, filepath.FromSlash(child))
		if why := checkSensitiveLocalPathInHome(fullLocal, c.homeDir, true); why != "" {
			return &UserError{
				Msg:  fmt.Sprintf("refused to carry conversation file %s: %s", CleanPath(child), why),
				Hint: "Remove private files from the agent's session folder before using --continue.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		return c.addFile(child, child, fi.Size())
	})
}

func conversationTooBigError(agentKind string, totalBytes, maxBytes int64) error {
	return &UserError{
		Msg:  fmt.Sprintf("local %s conversation holds %s, above sandbox.cp_max (%s)", agentKind, formatCopySize(totalBytes), formatCopySize(maxBytes)),
		Hint: "Raise [sandbox] cp_max in config.toml, or archive older local transcripts.",
		Code: "cp_too_big",
		Kind: KindRefused,
	}
}

func (c *convCollector) addFile(srcRel, dstRel string, size int64) error {
	cleanDst, err := api.CheckMirrorHomeRelPath(dstRel)
	if err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("refused to carry conversation file %s: %s", CleanPath(srcRel), CleanLine(err.Error())),
			Hint: "Keep private and credential files out of the conversation folder.",
			Code: "copy_sensitive",
			Kind: KindRefused,
		}
	}
	if len(c.files)+1 > c.maxEntries {
		return &UserError{
			Msg:  fmt.Sprintf("local %s conversation holds more than %d files", c.agent.Kind, c.maxEntries),
			Hint: fmt.Sprintf("Archive older transcripts or start a fresh session with %s run %s.", brand.Name, c.agent.Kind),
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	c.totalBytes += size
	if c.totalBytes > c.maxBytes {
		return conversationTooBigError(c.agent.Kind, c.totalBytes, c.maxBytes)
	}
	c.files = append(c.files, ConversationFile{SrcRel: srcRel, DestRel: cleanDst, Size: size})
	return nil
}
