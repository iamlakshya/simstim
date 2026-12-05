package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

func envValue(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok {
			return v
		}
	}
	return ""
}

// lookPath finds name in the given PATH value.
func lookPath(name, path string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, name)
		//nolint:gosec // G703: dir is a PATH entry and name contains no path separator
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed on this host (not found on PATH)", name)
}

// SessionImageLabel returns the human-readable image name recorded on m, or
// empty when m does not name an image.
func SessionImageLabel(m *Manifest) string {
	if m == nil {
		return ""
	}
	var refs []string
	if m.Image != nil {
		refs = append(refs, m.Image.Ref, m.Image.PlatformDigest, m.Image.Digest)
	}
	if m.Wall != nil {
		refs = append(refs, m.Wall.ImageRef)
	}
	return imageRefLabel(refs...)
}

func imageRefLabel(refs ...string) string {
	for _, r := range refs {
		if s := strings.TrimSpace(r); s != "" {
			return s
		}
	}
	return ""
}

func hasSessionImageWall(m *Manifest) bool {
	if !isWalled(m) {
		return false
	}
	switch m.Wall.Level {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	}
	return m.Image != nil
}

func programNotFoundInImageMessage(name, imageRef, detail string) string {
	var msg string
	if img := api.CleanText(strings.TrimSpace(imageRef), 200); img != "" {
		msg = name + " is not in the session's image " + img
	} else {
		msg = name + " is not in the session's image"
	}
	if detail != "" {
		msg += " (" + detail + ")"
	}
	return msg
}

func lookPathForSession(m *Manifest, name, path string) (string, error) {
	bin, err := lookPath(name, path)
	if err == nil {
		return bin, nil
	}
	if hasSessionImageWall(m) {
		return "", errors.New(programNotFoundInImageMessage(name, SessionImageLabel(m), "not found on PATH"))
	}
	return "", err
}

func formatStartExecError(m *Manifest, arg0 string, err error) error {
	if hasSessionImageWall(m) && errors.Is(err, os.ErrNotExist) &&
		!strings.HasPrefix(arg0, "/work/") && !strings.HasPrefix(arg0, "./") {
		return errors.New(programNotFoundInImageMessage(arg0, SessionImageLabel(m), "no such file or directory"))
	}
	return fmt.Errorf("start %s in a terminal: %w", arg0, err)
}
