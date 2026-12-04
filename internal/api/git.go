package api

import "strings"

// GitOpRepoInfo is the host helper's git operation that describes the git
// repository of a folder. The client runs it over SSH as
// `<helper> git-op repo.info`, with a RepoInfoArgs on stdin. The helper
// writes a JSON object on stdout: "repo", a RepoInfo, or "error", the error.
const GitOpRepoInfo = "repo.info"

// The errors of the host's git operations.
const (
	// CodeGitScope is the error of a git operation that could not start in
	// a scope under the sessions' slice, although the host has a systemd
	// user manager, or whose host could not say whether it has one.
	CodeGitScope = "git_scope"
	// CodeGitHooks is the error of a git operation that could not read the
	// hooks that git's config defines, or could not turn one off.
	CodeGitHooks = "git_hooks"
	// CodeGitTimeout is the error of a git operation that ran past its
	// deadline, and was stopped.
	CodeGitTimeout = "git_timeout"
	// CodeGitVersion is the error of a git operation that the host's git
	// cannot run safely: git 2.54, whose hooks in a repository's config no
	// switch turns off, or a git whose version the helper cannot read.
	CodeGitVersion = "git_version"
)

// RepoInfoArgs asks repo.info about a folder.
type RepoInfoArgs struct {
	// Dir is the folder on the host.
	Dir string `json:"dir,omitempty"`
	// Changes asks for the count of changed files too. That runs git status,
	// which can take a while in a large repository.
	Changes bool `json:"changes,omitempty"`
}

// RepoInfo is what repo.info says about a folder's git repository.
type RepoInfo struct {
	// Root is the top folder of the folder's work tree: a worktree's own.
	Root string `json:"root"`
	// Main is the main repository's folder, from git's common folder. Every
	// worktree of a repository has the same one.
	Main string `json:"main"`
	// Branch is the branch checked out there, or "HEAD" when it is detached.
	Branch string `json:"branch"`
	// Origin is the normalized git origin remote ("host/owner/repo"), when set.
	Origin string `json:"origin,omitempty"`
	// Dirty counts the files with uncommitted changes, when Changes asked.
	Dirty int `json:"dirty"`
}

// Canonical Git empty-tree object IDs for SHA-1 and SHA-256 repositories.
const (
	EmptyTreeOIDSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	EmptyTreeOIDSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

// IsEmptyTreeOID reports whether oid is Git's canonical empty-tree object ID
// for either a SHA-1 or a SHA-256 repository.
func IsEmptyTreeOID(oid string) bool {
	return strings.EqualFold(oid, EmptyTreeOIDSHA1) || strings.EqualFold(oid, EmptyTreeOIDSHA256)
}

// EmptyTreeOIDFor returns the canonical empty-tree object ID matching the hash
// length of oid (64-hex SHA-256 vs 40-hex SHA-1).
func EmptyTreeOIDFor(oid string) string {
	if len(oid) == 64 {
		return EmptyTreeOIDSHA256
	}
	return EmptyTreeOIDSHA1
}

// IsValidGitOID reports whether s is a valid full-length Git SHA-1 (40 hex
// characters) or SHA-256 (64 hex characters) object ID.
func IsValidGitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// NormalizeRepoOrigin strips scheme, userinfo, scp colon and .git suffix from a
// git remote URL, putting the host in lower case while keeping the case of the
// path so it matches [repos."<name>"] keys in config.toml (isolation spec 18.2).
func NormalizeRepoOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	hadScheme := false
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		switch strings.ToLower(scheme) {
		case "https", "http", "ssh", "git":
			s = rest
			hadScheme = true
		}
	}
	if !strings.Contains(s, "://") {
		slash := strings.IndexByte(s, '/')
		if at := strings.IndexByte(s, '@'); at >= 0 && (slash < 0 || at < slash) {
			s = s[at+1:]
		}
		if !hadScheme {
			if host, path, hasColon := strings.Cut(s, ":"); hasColon && !strings.Contains(host, "/") {
				s = host + "/" + strings.TrimPrefix(path, "/")
			}
		}
	}
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSpace(s)
	if host, path, ok := strings.Cut(s, "/"); ok {
		return strings.ToLower(host) + "/" + path
	}
	return strings.ToLower(s)
}

// ValidGitRefPath reports whether path is a syntactically safe relative Git
// reference path (either a full ref such as "refs/heads/main" or a branch
// suffix such as "topic/fix") within maxLen bytes, enforcing git-check-ref-format
// safety rules and rejecting control or bidi characters via CleanText.
func ValidGitRefPath(path string, maxLen int) bool {
	if path == "" || (maxLen > 0 && len(path) > maxLen) {
		return false
	}
	if strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") ||
		strings.Contains(path, "//") || strings.Contains(path, "..") ||
		strings.Contains(path, "@{") || strings.HasSuffix(path, ".") {
		return false
	}
	if strings.ContainsAny(path, " \t\r\n\x00~^:?*[\\") {
		return false
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	capLen := maxLen
	if capLen <= 0 {
		capLen = len(path)
	}
	if CleanText(path, capLen) != path {
		return false
	}
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

// ValidGitBundleRef reports whether ref is a safe "refs/..." Git reference
// accepted in pull bundle requests and headers (at most 256 bytes, with at
// least one component after "refs/").
func ValidGitBundleRef(ref string) bool {
	if !strings.HasPrefix(ref, "refs/") {
		return false
	}
	if strings.TrimPrefix(ref, "refs/") == "" {
		return false
	}
	return ValidGitRefPath(ref, 256)
}
