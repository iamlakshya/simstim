package api

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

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

// ValidDoor reports whether d names a known isolation door.
func ValidDoor(d Door) bool {
	switch d {
	case DoorNet, DoorPush, DoorMount, DoorSecret, DoorPort, DoorPaste, DoorSSHKey, DoorDevice:
		return true
	default:
		return false
	}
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
	p := strings.Trim(u.Path, "/")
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
