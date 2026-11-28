package client

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"unicode"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
)

// GuestHomeDir is the agent user's home folder inside walled sessions.
const GuestHomeDir = "/home/agent"

// CheckCPMax validates sandbox.cp_max and returns a UserError with code
// "cp_max_invalid" when invalid (spec 8.3 and 21.1).
func CheckCPMax(raw string) (bytes int64, canonical string, err error) {
	bytes, canonical, err = api.ParseCPMax(raw)
	if err != nil {
		return 0, "", &UserError{
			Msg:  api.CPMaxMessage(raw),
			Hint: api.CPMaxHint,
			Code: "cp_max_invalid",
			Kind: KindUsage,
		}
	}
	return bytes, canonical, nil
}

// WalledCPRoots returns the four guest folders that `cp` reaches inside a
// walled session (spec 21.1): /work, the agent's home folder, /tmp and /mnt.
func WalledCPRoots() []string {
	return []string{"/work", GuestHomeDir, "/tmp", "/mnt"}
}

// resolveRemotePath validates and resolves a remote `cp` path on sc. It refuses
// `..`, control characters, backslashes and ~user paths, expands `~` / `~/`
// using opt.RemoteHome, and enforces opt.AllowedRemoteRoots when set (spec 21.1).
func resolveRemotePath(sc *sftp.Client, raw string, opt CopyOptions, copyOut bool) (resolved, wd string, err error) {
	if err := validateRawRemotePath(raw); err != nil {
		return "", "", err
	}
	switch {
	case raw == "" || raw == ".":
		wd, err = sc.Getwd()
		if err != nil {
			return "", "", fmt.Errorf("read session workspace path: %w", err)
		}
		resolved = path.Clean(wd)
	case raw == "~" || strings.HasPrefix(raw, "~/"):
		if opt.RemoteHome == "" {
			return "", "", &UserError{
				Msg:  fmt.Sprintf("%s uses ~/, which expands to %s/ in sandboxed sessions only", CleanPath(raw), GuestHomeDir),
				Hint: "Use a path relative to the session workspace, or an absolute path on the host.",
				Code: "cp_path",
				Kind: KindRefused,
			}
		}
		if raw == "~" || raw == "~/" {
			resolved = path.Clean(opt.RemoteHome)
		} else {
			resolved = path.Join(opt.RemoteHome, strings.TrimPrefix(raw, "~/"))
		}
	case strings.HasPrefix(raw, "~"):
		return "", "", &UserError{
			Msg:  fmt.Sprintf("refused path %q: ~user paths are not allowed", CleanLine(raw)),
			Hint: "Use ~/ for the agent's home folder, or a path under /work, /home/agent, /tmp or /mnt.",
			Code: "cp_path",
			Kind: KindRefused,
		}
	case strings.HasPrefix(raw, "/"):
		resolved = path.Clean(raw)
	default:
		wd, err = sc.Getwd()
		if err != nil {
			return "", "", fmt.Errorf("read session workspace path: %w", err)
		}
		resolved = path.Join(wd, raw)
	}

	if len(opt.AllowedRemoteRoots) > 0 {
		if wd == "" {
			if cur, gerr := sc.Getwd(); gerr == nil {
				wd = path.Clean(cur)
			}
		}
		if deepestAllowedRoot(resolved, opt.AllowedRemoteRoots, wd) == "" {
			return "", "", outsideAllowedRootsError(resolved, copyOut)
		}
	}
	return resolved, wd, nil
}

func validateRawRemotePath(raw string) error {
	if strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, 0) || strings.ContainsFunc(raw, unicode.IsControl) {
		return &UserError{
			Msg:  fmt.Sprintf("refused path %q: it contains control characters or backslashes", CleanLine(raw)),
			Hint: "Pass a plain slash-separated path.",
			Code: "cp_path",
			Kind: KindRefused,
		}
	}
	if api.CleanText(raw, len(raw)+1) != raw {
		return &UserError{
			Msg:  fmt.Sprintf("refused path %q: it contains hidden or control characters", CleanLine(raw)),
			Hint: "Pass a plain slash-separated path.",
			Code: "cp_path",
			Kind: KindRefused,
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return &UserError{
				Msg:  fmt.Sprintf(`refused path %q: ".." is not allowed in cp paths`, CleanLine(raw)),
				Hint: `Name the target path directly without "..".`,
				Code: "cp_path",
				Kind: KindRefused,
			}
		}
	}
	return nil
}

// checkNoRemoteSymlinkAncestors walks every path component strictly below the
// deepest matching allowed root with SFTP Lstat so a planted symlink directory
// inside /work, /home/agent, /tmp or /mnt (for example /work/app/escape -> /etc)
// is never followed on copy-out or copy-in.
func checkNoRemoteSymlinkAncestors(sc *sftp.Client, remotePath, wd string, opt CopyOptions, copyOut bool) error {
	if len(opt.AllowedRemoteRoots) == 0 {
		return nil
	}
	clean := path.Clean(remotePath)
	base := deepestAllowedRoot(clean, opt.AllowedRemoteRoots, wd)
	if base == "" {
		return outsideAllowedRootsError(remotePath, copyOut)
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(clean, base), "/")
	if rel == "" {
		return nil
	}
	cur := base
	for _, seg := range strings.Split(rel, "/") {
		cur = cur + "/" + seg
		st, err := sc.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("inspect %s in session: %w", cur, err)
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			hint := "Copy from a plain path without symbolic links."
			if !copyOut {
				hint = "Copy into a plain folder without symbolic links."
			}
			return &UserError{
				Msg:  fmt.Sprintf("refused %s: %s is a symbolic link", CleanPath(remotePath), CleanPath(cur)),
				Hint: hint,
				Code: "cp_path",
				Kind: KindRefused,
			}
		}
	}
	return nil
}

// deepestAllowedRoot returns the longest allowed root (from allowed or wd)
// that contains p, or "" when p is outside all of them.
func deepestAllowedRoot(p string, allowed []string, wd string) string {
	p = path.Clean(p)
	best := ""
	consider := func(r string) {
		r = path.Clean(r)
		if r == "" || r == "/" || r == "." {
			return
		}
		if p == r || strings.HasPrefix(p, r+"/") {
			if len(r) > len(best) {
				best = r
			}
		}
	}
	for _, r := range allowed {
		consider(r)
	}
	if wd != "" {
		consider(wd)
	}
	return best
}

func outsideAllowedRootsError(p string, copyOut bool) error {
	hint := "Copy from a path under one of those folders."
	if !copyOut {
		hint = "Copy into a path under one of those folders."
	}
	return &UserError{
		Msg:  CleanPath(p) + " is outside the folders that cp reaches: /work, the agent's home folder, /tmp and /mnt",
		Hint: hint,
		Code: "cp_path",
		Kind: KindRefused,
	}
}
