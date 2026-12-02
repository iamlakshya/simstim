package api

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Model API server-tool grant names recognised by [network.model_tools] and
// `policy allow <host> --tools <name>` (isolation spec 7.2).
const (
	ModelToolWebFetch      = "web_fetch"
	ModelToolWebSearch     = "web_search"
	ModelToolCodeExecution = "code_execution"
	ModelToolMCP           = "mcp"
	ModelToolURLContent    = "url_content"
	ModelToolFiles         = "files"
)

// ModelToolGrantNames returns the six valid model API tool grant names.
func ModelToolGrantNames() []string {
	return []string{
		ModelToolWebFetch,
		ModelToolWebSearch,
		ModelToolCodeExecution,
		ModelToolMCP,
		ModelToolURLContent,
		ModelToolFiles,
	}
}

// ValidModelToolGrant reports whether name is one of the six spec 7.2 model
// tool grant names.
func ValidModelToolGrant(name string) bool {
	switch strings.TrimSpace(name) {
	case ModelToolWebFetch, ModelToolWebSearch, ModelToolCodeExecution,
		ModelToolMCP, ModelToolURLContent, ModelToolFiles:
		return true
	default:
		return false
	}
}

// NormalizeModelToolHost validates and lowercases a host or provider key in
// [network.model_tools] (such as "api.anthropic.com" or "anthropic").
func NormalizeModelToolHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap().String(), nil
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid model_tools host %q. Try: use a model host such as api.anthropic.com", raw)
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid model_tools host %q. Try: use a model host such as api.anthropic.com", raw)
		}
		for i := range len(label) {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("invalid model_tools host %q. Try: use a model host such as api.anthropic.com", raw)
			}
		}
	}
	return s, nil
}

// Door is one typed way across a sandbox wall (isolation spec 5.5).
type Door string

// Isolation doors supported by policy rules.
const (
	DoorNet    Door = "net"     // a host and port
	DoorPush   Door = "push"    // git pushes to one repository's session branches
	DoorMount  Door = "mount"   // a host folder
	DoorSecret Door = "secret"  // a secret, bound or exposed
	DoorPort   Door = "port"    // a port forwarded to the laptop
	DoorPaste  Door = "paste"   // file types for drops and pastes
	DoorSSHKey Door = "ssh-key" // a key that the sandbox's own SSH agent holds
	DoorDevice Door = "device"  // reserved
)

var validDoors = []string{
	string(DoorNet),
	string(DoorPush),
	string(DoorMount),
	string(DoorSecret),
	string(DoorSSHKey),
	string(DoorPort),
	string(DoorPaste),
	string(DoorDevice),
}

// ValidDoors returns a defensive copy of every policy door word in stable
// display order.
func ValidDoors() []string {
	return slices.Clone(validDoors)
}

// IsValidDoor reports whether door is one of the known policy door words.
func IsValidDoor(door string) bool {
	return slices.Contains(validDoors, door)
}

// ValidDoor reports whether d names a known isolation door.
func ValidDoor(d Door) bool {
	return IsValidDoor(string(d))
}

// NormalizePushRepo parses and canonicalises a git repository target for the
// push door into lowercase "<host>/<owner>/<repo>" form (without scheme or
// ".git" suffix). Wildcards, traversal segments and missing repository paths
// are refused.
func NormalizePushRepo(raw string) (host, repoPath, canonical string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("empty push repository target. Try: pass a repository such as github.com/owner/repo")
	}
	if strings.ContainsAny(s, " \t\r\n?#\\*") {
		return "", "", "", fmt.Errorf("push target %q must name one exact repository without wildcards or query strings. Try: pass github.com/owner/repo", raw)
	}
	// Handle SCP-style git@host:owner/repo.git syntax.
	if !strings.Contains(s, "://") {
		if at := strings.IndexByte(s, '@'); at >= 0 {
			rest := s[at+1:]
			if colon := strings.IndexByte(rest, ':'); colon > 0 {
				s = "https://" + rest[:colon] + "/" + strings.TrimPrefix(rest[colon+1:], "/")
			}
		} else {
			s = "https://" + s
		}
	}
	u, perr := url.Parse(s)
	if perr != nil || u.Hostname() == "" {
		return "", "", "", fmt.Errorf("invalid push repository %q. Try: pass github.com/owner/repo", raw)
	}
	if u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh" {
		return "", "", "", fmt.Errorf("unsupported scheme %q in push target %q. Try: pass github.com/owner/repo", u.Scheme, raw)
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if strings.Contains(host, "*") || strings.Contains(host, "..") {
		return "", "", "", fmt.Errorf("invalid host %q in push target %q. Try: pass an exact forge host such as github.com/owner/repo", host, raw)
	}
	p := strings.ToLower(strings.Trim(u.Path, "/"))
	p = strings.TrimSuffix(p, ".git")
	p = strings.TrimSuffix(p, "/")
	segs := strings.Split(p, "/")
	if len(segs) < 2 {
		return "", "", "", fmt.Errorf("push target %q must include owner and repository name. Try: pass github.com/owner/repo", raw)
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", "", fmt.Errorf("invalid repository path in push target %q. Try: pass github.com/owner/repo", raw)
		}
	}
	repoPath = strings.Join(segs, "/")
	return host, repoPath, host + "/" + repoPath, nil
}
