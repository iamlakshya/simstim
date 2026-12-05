package client

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// checkNonPOSIXWorkspaceNotHome enforces the same HOME-directory boundary as
// api.CheckGuestWorkspacePath for non-POSIX laptop paths (such as Windows drive
// paths) before falling back to /home/agent and /work/<base> inside the Linux
// sandbox. It rejects wsLocal when it is HOME itself or an ancestor containing
// HOME, using both filesystem identity (handling 8.3 short names, symlinks and
// junctions) and lexical comparison.
func checkNonPOSIXWorkspaceNotHome(homeDir, wsLocal string) error {
	if strings.TrimSpace(homeDir) == "" {
		return nil
	}
	if wsSt, err := os.Stat(wsLocal); err == nil {
		if homeSt, herr := os.Stat(homeDir); herr == nil {
			if os.SameFile(wsSt, homeSt) {
				return &UserError{
					Msg:  fmt.Sprintf("guest workspace %q cannot be the same folder as HOME (%s)", CleanPath(wsLocal), CleanPath(homeDir)),
					Hint: "Run inside a project folder.",
					Code: "bad_path",
					Kind: KindUsage,
				}
			}
			cur := filepath.Clean(homeDir)
			for {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
				if ancSt, aerr := os.Stat(cur); aerr == nil && os.SameFile(wsSt, ancSt) {
					return &UserError{
						Msg:  fmt.Sprintf("guest workspace %q cannot contain HOME (%s)", CleanPath(wsLocal), CleanPath(homeDir)),
						Hint: "Run inside a project folder.",
						Code: "bad_path",
						Kind: KindUsage,
					}
				}
			}
		}
	}

	normHome := normalizeNonPOSIXPath(homeDir)
	normWS := normalizeNonPOSIXPath(wsLocal)
	if normHome == "" || normWS == "" {
		return nil
	}
	if normWS == normHome {
		return &UserError{
			Msg:  fmt.Sprintf("guest workspace %q cannot be the same folder as HOME (%s)", CleanPath(wsLocal), CleanPath(homeDir)),
			Hint: "Run inside a project folder.",
			Code: "bad_path",
			Kind: KindUsage,
		}
	}
	prefix := strings.TrimSuffix(normWS, "/") + "/"
	if strings.HasPrefix(normHome, prefix) {
		return &UserError{
			Msg:  fmt.Sprintf("guest workspace %q cannot contain HOME (%s)", CleanPath(wsLocal), CleanPath(homeDir)),
			Hint: "Run inside a project folder.",
			Code: "bad_path",
			Kind: KindUsage,
		}
	}
	return nil
}

func normalizeNonPOSIXPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.TrimPrefix(p, `\\?\`)
	p = strings.ReplaceAll(p, `\`, "/")
	p = path.Clean(p)
	p = strings.TrimRight(p, "/")
	if len(p) == 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
		p += "/"
	}
	return strings.ToLower(p)
}

func nonPOSIXPathBase(wsLocal string) string {
	cleaned := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(wsLocal), `\`, "/"), "/")
	if cleaned == "" {
		return "project"
	}
	base := path.Base(cleaned)
	if base == "" || base == "." || base == "/" || base == ".." || strings.HasSuffix(base, ":") {
		return "project"
	}
	return base
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
