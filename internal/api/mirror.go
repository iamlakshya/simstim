package api

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/pelletier/go-toml/v2"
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
		return "", fmt.Errorf(`sandbox.mirror_private must be "skip" or "refuse", not %q. Try: set [sandbox] mirror_private = "skip" or "refuse" in config.toml`, raw)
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
		return "", fmt.Errorf("guest home %q cannot be under /work. Try: use your laptop home directory", raw)
	}
	return clean, nil
}

// CheckGuestWorkspacePath validates a guest workspace mount path against
// guestHome (already validated, or empty for DefaultGuestHome). A workspace
// nested inside guestHome (such as /Users/me/src/app inside "/Users/me")
// is allowed; workspace == guestHome or guestHome inside workspace is refused.
func CheckGuestWorkspacePath(raw, guestHome string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("guest workspace path is empty. Try: pass an absolute workspace path")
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
		return "", fmt.Errorf("guest workspace %q cannot be the same folder as HOME (%s). Try: run inside a project folder", raw, home)
	}
	if strings.HasPrefix(home, clean+"/") {
		return "", fmt.Errorf("guest workspace %q cannot contain HOME (%s). Try: run inside a project folder", raw, home)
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
		return "", fmt.Errorf("guest working directory %q must be inside workspace %q. Try: run from inside the project folder", raw, ws)
	}
	return clean, nil
}

func checkCleanGuestAbsPath(label, raw string, forbidColon bool) (string, error) {
	if strings.ContainsRune(raw, 0) || strings.ContainsFunc(raw, unicode.IsControl) {
		return "", fmt.Errorf("%s %q contains control characters. Try: use a standard folder path", label, CleanText(raw, 120))
	}
	if forbidColon && strings.ContainsRune(raw, ':') {
		return "", fmt.Errorf("%s %q cannot contain ':' characters. Try: use a standard home directory path", label, CleanText(raw, 120))
	}
	if !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%s %q must be a POSIX absolute path. Try: pass a path starting with /", label, CleanText(raw, 120))
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%s %q must not contain '..' segments. Try: pass a clean absolute path", label, CleanText(raw, 120))
		}
	}
	clean := path.Clean(raw)
	if protectedGuestExact[clean] {
		return "", fmt.Errorf("%s %q is a protected directory. Try: use a user home or project directory", label, clean)
	}
	for _, pfx := range protectedGuestPrefixes {
		if clean == pfx || strings.HasPrefix(clean, pfx+"/") {
			return "", fmt.Errorf("%s %q cannot be inside system directory %s. Try: use a user home or project directory", label, clean, pfx)
		}
	}
	return clean, nil
}

var refusedMirrorStartupFiles = map[string]bool{
	".bashrc":       true,
	".profile":      true,
	".bash_profile": true,
	".bash_login":   true,
	".zshrc":        true,
	".zprofile":     true,
	".zshenv":       true,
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
		return "", fmt.Errorf("invalid mirrored home path %q. Try: mirror regular settings paths under HOME", CleanText(rel, 120))
	}
	if strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("mirrored home path %q must be relative to HOME. Try: pass a path relative to HOME", CleanText(rel, 120))
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", fmt.Errorf("mirrored home path %q must not contain '..'. Try: pass a clean relative path", CleanText(rel, 120))
		}
	}
	clean := path.Clean(rel)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", fmt.Errorf("invalid mirrored home path %q. Try: mirror regular settings paths under HOME", CleanText(rel, 120))
	}
	if refusedMirrorStartupFiles[clean] {
		return "", fmt.Errorf("refusing to mirror shell startup file %q. Try: keep shell scripts out of mirrored settings", clean)
	}
	firstSeg, _, _ := strings.Cut(clean, "/")
	if refusedMirrorPrivateRoots[firstSeg] {
		return "", fmt.Errorf("refusing to mirror private folder %q. Try: pass secrets through [secrets] instead", firstSeg)
	}
	base := strings.ToLower(path.Base(clean))
	if isRefusedMirrorCredentialName(base) {
		return "", fmt.Errorf("refusing to mirror credential file %q. Try: authenticate through the model gateway or [secrets]", clean)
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
		return fmt.Errorf("mirrored settings hold %d files, above the %d-file limit. Try: keep fewer files in agent settings folders", len(files), MaxMirrorHomeFiles)
	}
	var total int64
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		clean, err := CheckMirrorHomeRelPath(f.RelPath)
		if err != nil {
			return err
		}
		if seen[clean] {
			return fmt.Errorf("duplicate mirrored home file %q. Try: update the client", clean)
		}
		seen[clean] = true
		n := int64(len(f.Data))
		if n > MaxMirrorHomeFileBytes {
			return fmt.Errorf("mirrored settings file %q is %d bytes, above the %d-byte limit. Try: keep settings files small", clean, n, MaxMirrorHomeFileBytes)
		}
		total += n
		if total > MaxMirrorHomeTotalBytes {
			return fmt.Errorf("mirrored settings total %d bytes, above the %d-byte limit. Try: keep agent settings folders small", total, MaxMirrorHomeTotalBytes)
		}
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

var strippedMirrorTOMLCredKeys = map[string]bool{
	"openai_api_key":            true,
	"api_key":                   true,
	"experimental_bearer_token": true,
	"bearer_token":              true,
	"access_token":              true,
	"refresh_token":             true,
}

// StripSensitiveTOMLKeys recursively removes inline credential keys from a
// decoded TOML document, including nested tables and arrays of tables (`[[...]]`).
// It reports whether any key was removed.
func StripSensitiveTOMLKeys(m map[string]any) bool {
	if m == nil {
		return false
	}
	removed := false
	for k, v := range m {
		if strippedMirrorTOMLCredKeys[strings.ToLower(k)] {
			delete(m, k)
			removed = true
			continue
		}
		if stripSensitiveTOMLValue(v) {
			removed = true
		}
	}
	return removed
}

func stripSensitiveTOMLValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		return StripSensitiveTOMLKeys(x)
	case []any:
		removed := false
		for _, elem := range x {
			if stripSensitiveTOMLValue(elem) {
				removed = true
			}
		}
		return removed
	case []map[string]any:
		removed := false
		for _, elem := range x {
			if StripSensitiveTOMLKeys(elem) {
				removed = true
			}
		}
		return removed
	default:
		return false
	}
}

// SanitizeMirrorHomeFileData strips inline credential keys from mirrored TOML
// settings files (such as ~/.codex/config.toml) before they leave the laptop,
// before they are stored on host disk, and before they are written in the guest.
// Malformed TOML is refused so unparseable files cannot smuggle credentials.
func SanitizeMirrorHomeFileData(relPath string, data []byte) ([]byte, error) {
	if !strings.HasSuffix(strings.ToLower(relPath), ".toml") {
		return data, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return data, nil
	}
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("mirrored TOML setting %q could not be parsed (%w). Try: fix the TOML syntax in %s", CleanText(relPath, 120), err, CleanText(relPath, 120))
	}
	if !StripSensitiveTOMLKeys(doc) {
		return data, nil
	}
	out, err := toml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode sanitized TOML setting %q: %w", CleanText(relPath, 120), err)
	}
	return out, nil
}
