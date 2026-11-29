package host

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

const maxConversationEntries = 10_000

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
		appendConversationAudit(m.ID, count)
	}
	return nil
}

func seedMicroVMConversationCopy(m *Manifest, stageDir, stateDir string, conv *api.ConversationCopySpec) error {
	if conv == nil {
		return nil
	}
	allowed := allAgentStateDirs()
	if m.Wall != nil && len(m.Wall.StateDirs) > 0 {
		allowed = m.Wall.StateDirs
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create microvm state folder: %w", err)
	}
	count, err := copyConversationStage(stageDir, conv.StageRel, stateDir, allowed, effectiveConversationMaxBytes(conv.MaxBytes))
	if err != nil {
		return err
	}
	if count > 0 {
		appendConversationAudit(m.ID, count)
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
	rel, err := cleanStageRel(stageRel)
	if err != nil {
		return 0, err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return 0, UserError("upload", "staged conversation files are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	st, err := stageRoot.Lstat(rel)
	if err != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		return 0, UserError("upload", "staged conversation folder is missing", "Run the command again.")
	}
	dstRoot, err := os.OpenRoot(dstBase)
	if err != nil {
		return 0, fmt.Errorf("open session state folder %s: %w", dstBase, err)
	}
	defer dstRoot.Close()

	cleanAllowed := normalizeAllowedStateDirs(allowedStateDirs)
	var files int
	var totalBytes int64
	if err := copyConversationWalk(stageRoot, rel, dstRoot, "", cleanAllowed, maxBytes, &files, &totalBytes); err != nil {
		return 0, err
	}
	return files, nil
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

func copyConversationWalk(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, allowed []string, maxBytes int64, files *int, totalBytes *int64) error {
	entries, err := fs.ReadDir(srcRoot.FS(), srcRel)
	if err != nil {
		return fmt.Errorf("read staged conversation folder %s: %w", srcRel, err)
	}
	for _, e := range entries {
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
			if err := copyConversationWalk(srcRoot, childSrc, dstRoot, childDst, allowed, maxBytes, files, totalBytes); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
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
		*files++
		if *files > maxConversationEntries {
			return UserError("cp_too_big",
				fmt.Sprintf("conversation holds more than %d files", maxConversationEntries),
				"Archive older local transcripts or start a fresh session.")
		}
		*totalBytes += fi.Size()
		if *totalBytes > maxBytes {
			return UserError("cp_too_big",
				fmt.Sprintf("conversation exceeds the %d-byte limit", maxBytes),
				"Raise [sandbox] cp_max in config.toml, or archive older local transcripts.")
		}
		// Never mark conversation transcripts executable inside the sandbox.
		if err := copyFileBetweenRoots(srcRoot, childSrc, dstRoot, cleanDst, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func appendConversationAudit(sessionID string, fileCount int) {
	f, err := os.OpenFile(paths.AuditLog(sessionID), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	line, err := json.Marshal(struct {
		Time    string `json:"time"`
		Event   string `json:"event"`
		Session string `json:"session"`
		Detail  string `json:"detail"`
	}{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Event:   "conversation_in",
		Session: sessionID,
		Detail:  fmt.Sprintf("files=%d", fileCount),
	})
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
}
