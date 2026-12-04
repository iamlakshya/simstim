package api

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"
)

// FeatureMirror is advertised by helpers that support mirrored laptop paths
// (GuestHome, WorkspaceGuest, GuestCwd), dirty patch/untracked git seeding,
// non-git workspace copies, and laptop agent settings + git identity refresh
// (decision 0061).
const FeatureMirror = "mirror"

// FeatureContinue is advertised by helpers that support carrying local agent
// conversations into a session with NewArgs.Continue and ConversationCopy, and
// reading persisted StateDirs over stopped-sandbox SFTP (decision 0067).
const FeatureContinue = "continue"

// Mirror-private modes for [sandbox] mirror_private (decision 0067).
const (
	MirrorPrivateSkip   = "skip"
	MirrorPrivateRefuse = "refuse"
	MaxLeftOnLaptop     = 64
)

// ParseMirrorPrivate validates [sandbox] mirror_private ("skip" or "refuse").
// Empty defaults to MirrorPrivateSkip.
func ParseMirrorPrivate(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", MirrorPrivateSkip:
		return MirrorPrivateSkip, nil
	case MirrorPrivateRefuse:
		return MirrorPrivateRefuse, nil
	default:
		return "", hintError(fmt.Sprintf(`sandbox.mirror_private must be "skip" or "refuse", not %q`, raw), `Set [sandbox] mirror_private = "skip" or "refuse" in config.toml.`)
	}
}

// CleanLeftOnLaptop sanitizes, deduplicates, sorts and bounds the list of
// private workspace paths skipped during mirroring (decision 0067).
func CleanLeftOnLaptop(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, min(len(paths), MaxLeftOnLaptop))
	for _, raw := range paths {
		if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
			continue
		}
		clean := strings.ReplaceAll(strings.TrimSpace(CleanText(raw, 256)), "\\", "/")
		clean = path.Clean(strings.TrimPrefix(clean, "./"))
		if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			continue
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	if len(out) > MaxLeftOnLaptop {
		out = out[:MaxLeftOnLaptop]
	}
	return out
}

// Default guest agent identity inside walled sessions (isolation spec 7.1, 17.10).
const (
	// DefaultGuestHome is the default home directory inside walled sessions when
	// GuestHome is not set.
	DefaultGuestHome = "/home/agent"
	// MaxGuestPathBytes caps mirrored guest HOME, workspace, config and cwd
	// paths so their raw base64url encoding fits within microVM boot flag caps
	// (base64.RawURLEncoding.EncodedLen(768) == 1024).
	MaxGuestPathBytes = 768
	// GuestAgentUID is the dedicated unprivileged UID for the guest agent.
	GuestAgentUID = 1000
	// GuestAgentGID is the primary GID for the guest agent.
	GuestAgentGID = 1000
)

// Bounds for mirrored non-secret laptop agent settings transferred per start.
// MaxMirrorHomeTotalBytes is capped at 2 MiB raw (~2.67 MiB base64 in JSON)
// so single proto.TRequest frames (4 MiB limit) always keep ample headroom for
// env, secrets and CA certificates.
const (
	MaxMirrorHomeFiles      = 256
	MaxMirrorHomeCleanDirs  = 256
	MaxMirrorHomeFileBytes  = 1 << 20 // 1 MiB per file
	MaxMirrorHomeTotalBytes = 2 << 20 // 2 MiB total raw
)

// HomeFile is one non-secret laptop settings file mirrored under the sandbox's
// HOME directory and refreshed on each start (decision 0061).
type HomeFile struct {
	RelPath string `json:"rel_path"`
	Data    []byte `json:"data"`
	Mode    uint32 `json:"mode,omitempty"`
}

// WorkspaceCopySpec names a staged non-git laptop folder uploaded over SFTP
// into the session's workspace within cp_max (decision 0061).
type WorkspaceCopySpec struct {
	StageRel string `json:"stage_rel"`
}

// ConversationCopySpec names staged local agent conversation files uploaded
// over SFTP into the session's persisted StateDirs before start (decision 0067).
type ConversationCopySpec struct {
	StageRel string `json:"stage_rel"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

// GuestSeedItem describes one staged git repository packed for guest-side
// extraction so wall-init can clone and patch it inside the sandbox using the
// guest image's git when the host has no usable git binary (decision 0061).
// Process and gVisor walls set DestGuest to the bind-mounted absolute path;
// microvm walls use DestRel relative to WorkspaceGuest.
type GuestSeedItem struct {
	Name         string `json:"name"`
	DestRel      string `json:"dest_rel,omitempty"`
	DestGuest    string `json:"dest_guest,omitempty"`
	Branch       string `json:"branch"`
	Detached     bool   `json:"detached,omitempty"`
	Origin       string `json:"origin,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	UserEmail    string `json:"user_email,omitempty"`
	BundleRel    string `json:"bundle_rel"`
	PatchRel     string `json:"patch_rel,omitempty"`
	UntrackedRel string `json:"untracked_rel,omitempty"`
	CwdRel       string `json:"cwd_rel,omitempty"`
}

// MirrorRefreshArgs updates a session's mirrored laptop settings and git
// identity so the next start (or resume) applies fresh copies without touching
// credentials (decision 0061).
type MirrorRefreshArgs struct {
	ID            string     `json:"id"`
	HomeFiles     []HomeFile `json:"home_files,omitempty"`
	HomeCleanDirs []string   `json:"home_clean_dirs,omitempty"`
	GitUserName   string     `json:"git_user_name,omitempty"`
	GitUserEmail  string     `json:"git_user_email,omitempty"`
}

// protectedGuestPrefixes are system directories inside a sandbox that mirrored
// laptop HOME or workspace paths must never overwrite or mount inside.
var protectedGuestPrefixes = []string{
	"/bin",
	"/sbin",
	"/lib",
	"/lib64",
	"/usr",
	"/etc",
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/opt",
	"/boot",
	"/root",
}

// protectedGuestExact are container directories that must not themselves be
// used directly as a mirrored HOME or workspace root (their subdirectories,
// such as /home/dev or /Users/me/app, are allowed).
var protectedGuestExact = map[string]bool{
	"/":        true,
	"/tmp":     true,
	"/var":     true,
	"/var/tmp": true,
	"/home":    true,
	"/Users":   true,
	"/mnt":     true,
}

// CheckGuestHomePath validates a guest HOME directory path (empty returns
// DefaultGuestHome). It rejects non-absolute paths, traversal segments,
// colons/control characters (which would corrupt /etc/passwd), and system paths.
func CheckGuestHomePath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return DefaultGuestHome, nil
	}
	clean, err := checkCleanGuestAbsPath("guest home", raw, true)
	if err != nil {
		return "", err
	}
	if clean == "/work" || strings.HasPrefix(clean, "/work/") {
		return "", hintError(fmt.Sprintf("guest home %q cannot be under /work", raw), "Use your laptop home directory.")
	}
	return clean, nil
}

// CheckGuestConfigDir validates an agent config directory override (such as
// CODEX_HOME). Unlike CheckGuestHomePath, directories inside /work are allowed,
// while relative paths, traversal segments, control characters and system
// directories are refused.
func CheckGuestConfigDir(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", hintError("agent config directory is empty", "Pass an absolute directory path.")
	}
	return checkCleanGuestAbsPath("agent config directory", raw, false)
}

// CheckGuestWorkspacePath validates a guest workspace mount path against
// guestHome (already validated, or empty for DefaultGuestHome). A workspace
// nested inside guestHome (such as /Users/me/src/app inside "/Users/me")
// is allowed; workspace == guestHome or guestHome inside workspace is refused.
func CheckGuestWorkspacePath(raw, guestHome string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", hintError("guest workspace path is empty", "Pass an absolute workspace path.")
	}
	clean, err := checkCleanGuestAbsPath("guest workspace", raw, false)
	if err != nil {
		return "", err
	}
	home := guestHome
	if home == "" {
		home = DefaultGuestHome
	} else {
		home = path.Clean(home)
	}
	if clean == home {
		return "", hintError(fmt.Sprintf("guest workspace %q cannot be the same folder as HOME (%s)", raw, home), "Run inside a project folder.")
	}
	if strings.HasPrefix(home, clean+"/") {
		return "", hintError(fmt.Sprintf("guest workspace %q cannot contain HOME (%s)", raw, home), "Run inside a project folder.")
	}
	return clean, nil
}

// CheckGuestCwd validates an optional guest working directory inside workspace.
// Empty returns workspace.
func CheckGuestCwd(raw, workspace string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return workspace, nil
	}
	clean, err := checkCleanGuestAbsPath("guest working directory", raw, false)
	if err != nil {
		return "", err
	}
	ws := path.Clean(workspace)
	if clean != ws && !strings.HasPrefix(clean, ws+"/") {
		return "", hintError(fmt.Sprintf("guest working directory %q must be inside workspace %q", raw, ws), "Run from inside the project folder.")
	}
	return clean, nil
}

func checkCleanGuestAbsPath(label, raw string, forbidColon bool) (string, error) {
	if strings.ContainsRune(raw, 0) || strings.ContainsFunc(raw, unicode.IsControl) {
		return "", hintError(fmt.Sprintf("%s %q contains control characters", label, CleanText(raw, 120)), "Use a standard folder path.")
	}
	if forbidColon && strings.ContainsRune(raw, ':') {
		return "", hintError(fmt.Sprintf("%s %q cannot contain ':' characters", label, CleanText(raw, 120)), "Use a standard home directory path.")
	}
	if !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') {
		return "", hintError(fmt.Sprintf("%s %q must be a POSIX absolute path", label, CleanText(raw, 120)), "Pass a path starting with /.")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", hintError(fmt.Sprintf("%s %q must not contain '..' segments", label, CleanText(raw, 120)), "Pass a clean absolute path.")
		}
	}
	clean := path.Clean(raw)
	if len(clean) > MaxGuestPathBytes {
		return "", hintError(fmt.Sprintf("%s is %d bytes, over the %d-byte limit", label, len(clean), MaxGuestPathBytes), "Use a shorter directory path.")
	}
	if protectedGuestExact[clean] {
		return "", hintError(fmt.Sprintf("%s %q is a protected directory", label, clean), "Use a user home or project directory.")
	}
	for _, pfx := range protectedGuestPrefixes {
		if clean == pfx || strings.HasPrefix(clean, pfx+"/") {
			return "", hintError(fmt.Sprintf("%s %q cannot be inside system directory %s", label, clean, pfx), "Use a user home or project directory.")
		}
	}
	return clean, nil
}

var refusedMirrorPrivateRoots = map[string]bool{
	".ssh":    true,
	".aws":    true,
	".gnupg":  true,
	".kube":   true,
	".docker": true,
}

var refusedMirrorCredentialNames = map[string]bool{
	"auth.json":         true,
	".credentials.json": true,
	"credentials.json":  true,
	".netrc":            true,
	".git-credentials":  true,
	".npmrc":            true,
	".pypirc":           true,
}

// CheckMirrorHomeRelPath validates one relative path under the sandbox's HOME
// for mirrored laptop settings (decision 0061). It refuses absolute paths,
// traversal, shell startup scripts, private folders, and credential files.
func CheckMirrorHomeRelPath(rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') || strings.ContainsFunc(rel, unicode.IsControl) {
		return "", hintError(fmt.Sprintf("invalid mirrored home path %q", CleanText(rel, 120)), "Mirror regular settings paths under HOME.")
	}
	if strings.HasPrefix(rel, "/") {
		return "", hintError(fmt.Sprintf("mirrored home path %q must be relative to HOME", CleanText(rel, 120)), "Pass a path relative to HOME.")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", hintError(fmt.Sprintf("mirrored home path %q must not contain '..'", CleanText(rel, 120)), "Pass a clean relative path.")
		}
	}
	clean := path.Clean(rel)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", hintError(fmt.Sprintf("invalid mirrored home path %q", CleanText(rel, 120)), "Mirror regular settings paths under HOME.")
	}
	if IsRefusedStartupPath(clean) {
		return "", hintError(fmt.Sprintf("refusing to mirror shell startup file %q", clean), "Keep shell scripts out of mirrored settings.")
	}
	firstSeg, _, _ := strings.Cut(clean, "/")
	if refusedMirrorPrivateRoots[firstSeg] {
		return "", hintError(fmt.Sprintf("refusing to mirror private folder %q", firstSeg), "Pass secrets through [secrets] instead.")
	}
	base := strings.ToLower(path.Base(clean))
	if isRefusedMirrorCredentialName(base) {
		return "", hintError(fmt.Sprintf("refusing to mirror credential file %q", clean), "Authenticate through the model gateway or [secrets].")
	}
	return clean, nil
}

func isRefusedMirrorCredentialName(lowerBase string) bool {
	if refusedMirrorCredentialNames[lowerBase] {
		return true
	}
	switch {
	case lowerBase == ".env", strings.HasPrefix(lowerBase, ".env."):
		return true
	case strings.HasSuffix(lowerBase, ".pem"), strings.HasSuffix(lowerBase, ".key"):
		return true
	case strings.HasPrefix(lowerBase, "id_"), strings.HasPrefix(lowerBase, "credentials"):
		return true
	default:
		return false
	}
}

// ValidateMirrorHomeFiles validates a slice of mirrored settings files and
// optional directory prefixes to refresh, enforcing file counts, byte caps,
// and credential/path guards.
func ValidateMirrorHomeFiles(files []HomeFile, cleanDirs []string) error {
	if len(files) > MaxMirrorHomeFiles {
		return hintError(fmt.Sprintf("mirrored settings hold %d files, above the %d-file limit", len(files), MaxMirrorHomeFiles), "Keep fewer files in agent settings folders.")
	}
	var total int64
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		clean, err := CheckMirrorHomeRelPath(f.RelPath)
		if err != nil {
			return err
		}
		if seen[clean] {
			return hintError(fmt.Sprintf("duplicate mirrored home file %q", clean), "Update the client.")
		}
		seen[clean] = true
		n := int64(len(f.Data))
		if n > MaxMirrorHomeFileBytes {
			return hintError(fmt.Sprintf("mirrored settings file %q is %d bytes, above the %d-byte limit", clean, n, MaxMirrorHomeFileBytes), "Keep settings files small.")
		}
		total += n
		if total > MaxMirrorHomeTotalBytes {
			return hintError(fmt.Sprintf("mirrored settings total %d bytes, above the %d-byte limit", total, MaxMirrorHomeTotalBytes), "Keep agent settings folders small.")
		}
	}
	if len(cleanDirs) > MaxMirrorHomeCleanDirs {
		return hintError(fmt.Sprintf("mirrored settings list %d clean directories, above the %d-directory limit", len(cleanDirs), MaxMirrorHomeCleanDirs), "Keep fewer mirrored agent settings folders.")
	}
	for _, d := range cleanDirs {
		if _, err := CheckMirrorHomeRelPath(d); err != nil {
			return err
		}
	}
	return nil
}

// CleanGitIdentityValue strips control characters from a git user.name or
// user.email value before storing or writing it to ~/.gitconfig.
func CleanGitIdentityValue(s string) string {
	return strings.TrimSpace(CleanText(s, 256))
}
