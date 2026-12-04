package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

const maxConversationDepth = 32

var maxConversationEntries = 10_000

// applyMirrorConversationCopy places staged local agent conversation files
// into a process or gVisor session's persisted StateDirs folder before the
// sandbox starts (decision 0067). Every path is validated against
// api.CheckMirrorHomeRelPath and confined to allowedStateDirs.
func applyMirrorConversationCopy(m *Manifest, stageDir string, conv *api.ConversationCopySpec) error {
	if conv == nil {
		return nil
	}
	if !isSandboxedWall(m) {
		return UserError("continue_wall",
			"carrying a local conversation needs a walled session",
			"Start the session with a sandbox wall such as process, gvisor or microvm.")
	}
	allowed := m.Wall.StateDirs
	if len(allowed) == 0 {
		allowed = allAgentStateDirs()
	}
	stateBase := paths.SessionStateDir(m.ID)
	if err := paths.EnsurePrivateDir(stateBase); err != nil {
		return err
	}
	count, err := copyConversationStage(stageDir, conv.StageRel, stateBase, allowed, effectiveConversationMaxBytes(conv.MaxBytes))
	if err != nil {
		return err
	}
	if count > 0 {
		AppendAuditEntry(m.ID, "conversation_in", m.Wall.Level, m.Wall.Driver, fmt.Sprintf("files=%d", count))
	}
	return nil
}

func seedMicroVMConversationCopy(m *Manifest, stageDir, stateDir string, conv *api.ConversationCopySpec) error {
	if conv == nil {
		return nil
	}
	allowed := allAgentStateDirs()
	var wallLevel, wallDriver string
	if m.Wall != nil {
		wallLevel, wallDriver = m.Wall.Level, m.Wall.Driver
		if len(m.Wall.StateDirs) > 0 {
			allowed = m.Wall.StateDirs
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create microvm state folder: %w", err)
	}
	count, err := copyConversationStage(stageDir, conv.StageRel, stateDir, allowed, effectiveConversationMaxBytes(conv.MaxBytes))
	if err != nil {
		return err
	}
	if count > 0 {
		AppendAuditEntry(m.ID, "conversation_in", wallLevel, wallDriver, fmt.Sprintf("files=%d", count))
	}
	return nil
}

func effectiveConversationMaxBytes(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return api.DefaultCPMaxBytes
	}
	return maxBytes
}

func copyConversationStage(stageDir, stageRel, dstBase string, allowedStateDirs []string, maxBytes int64) (int, error) {
	stageRoot, rel, err := openValidatedStageDir(stageDir, stageRel, "upload", "conversation")
	if err != nil {
		return 0, err
	}
	defer stageRoot.Close()

	dstRoot, err := os.OpenRoot(dstBase)
	if err != nil {
		return 0, fmt.Errorf("open session state folder %s: %w", dstBase, err)
	}
	defer dstRoot.Close()

	cleanAllowed := normalizeAllowedStateDirs(allowedStateDirs)
	budget := conversationCopyBudget{maxBytes: maxBytes}
	if err := copyConversationWalk(stageRoot, rel, dstRoot, "", cleanAllowed, 0, &budget); err != nil {
		return 0, err
	}
	return budget.files, nil
}

type conversationCopyBudget struct {
	entries    int
	files      int
	totalBytes int64
	maxBytes   int64
}

func normalizeAllowedStateDirs(dirs []string) []string {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		c := path.Clean(strings.ReplaceAll(d, "\\", "/"))
		if c == "" || c == "." || strings.HasPrefix(c, "/") || strings.HasPrefix(c, "..") {
			continue
		}
		out = append(out, c)
	}
	return out
}

func insideAllowedStateDir(rel string, allowed []string) bool {
	for _, dir := range allowed {
		if rel == dir || strings.HasPrefix(rel, dir+"/") {
			return true
		}
	}
	return false
}

func copyConversationWalk(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, allowed []string, depth int, budget *conversationCopyBudget) error {
	if depth > maxConversationDepth {
		return UserError("cp_too_big",
			fmt.Sprintf("conversation folder exceeds maximum nesting depth (%d)", maxConversationDepth),
			"Archive older local transcripts or start a fresh session.")
	}
	return readDirBatchInRoot(srcRoot, srcRel, func(e fs.DirEntry) error {
		budget.entries++
		if budget.entries > maxConversationEntries {
			return UserError("cp_too_big",
				fmt.Sprintf("conversation holds more than %d files and folders", maxConversationEntries),
				"Archive older local transcripts or start a fresh session.")
		}
		name := e.Name()
		childSrc := srcRel + "/" + name
		childDst := name
		if dstRel != "" {
			childDst = dstRel + "/" + name
		}
		fi, err := srcRoot.Lstat(childSrc)
		if err != nil {
			return fmt.Errorf("stat staged conversation %s: %w", childSrc, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return UserError("cp_path", "refused symbolic link in staged conversation files", "Keep only regular conversation files.")
		}
		if fi.IsDir() {
			return copyConversationWalk(srcRoot, childSrc, dstRoot, childDst, allowed, depth+1, budget)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		cleanDst, perr := api.CheckMirrorHomeRelPath(childDst)
		if perr != nil {
			return mirrorPathError(perr)
		}
		if !insideAllowedStateDir(cleanDst, allowed) {
			return UserError("cp_path",
				fmt.Sprintf("refused staged conversation file %q outside agent state folders", api.CleanText(cleanDst, 120)),
				"Only files inside the agent's conversation state folders may be carried.")
		}
		rem := budget.maxBytes - budget.totalBytes
		if rem < 0 || fi.Size() > rem {
			return UserError("cp_too_big",
				fmt.Sprintf("conversation exceeds the %d-byte limit", budget.maxBytes),
				"Raise [sandbox] cp_max in config.toml, or archive older local transcripts.")
		}
		// Never mark conversation transcripts executable inside the sandbox.
		n, err := copyFileBetweenRootsBounded(srcRoot, childSrc, dstRoot, cleanDst, 0o600, rem)
		if errors.Is(err, errCopyTooBig) {
			return UserError("cp_too_big",
				fmt.Sprintf("conversation exceeds the %d-byte limit", budget.maxBytes),
				"Raise [sandbox] cp_max in config.toml, or archive older local transcripts.")
		}
		if err != nil {
			return err
		}
		budget.files++
		budget.totalBytes += n
		return nil
	})
}
