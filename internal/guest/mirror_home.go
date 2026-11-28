package guest

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

// applyStartMirrorHome writes non-secret laptop agent settings files and
// git user.name / user.email into the sandbox's HOME directory before the
// model gateway configures its provider overrides (decision 0061).
// All writes stay strictly inside os.OpenRoot(homeDir) without following symlinks.
func applyStartMirrorHome(a StartReq, env []string) error {
	rawHome := envLookup(env, "HOME")
	if rawHome == "" {
		return nil
	}
	if len(a.HomeFiles) == 0 && len(a.HomeCleanDirs) == 0 && a.GitUserName == "" && a.GitUserEmail == "" {
		return nil
	}
	homeDir, err := api.CheckGuestHomePath(rawHome)
	if err != nil {
		return fmt.Errorf("guest mirror: invalid home %q: %w", rawHome, err)
	}
	if err := api.ValidateMirrorHomeFiles(a.HomeFiles, a.HomeCleanDirs); err != nil {
		return err
	}
	//nolint:gosec // G703: homeDir is validated as a clean absolute non-system path by api.CheckGuestHomePath
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("guest mirror: create home %s: %w", homeDir, err)
	}
	root, err := os.OpenRoot(homeDir)
	if err != nil {
		return fmt.Errorf("guest mirror: open home %s: %w", homeDir, err)
	}
	defer root.Close()

	for _, rawDir := range a.HomeCleanDirs {
		cleanDir, err := api.CheckMirrorHomeRelPath(rawDir)
		if err != nil {
			return err
		}
		if err := clearDirContentsInRoot(root, cleanDir); err != nil {
			return err
		}
	}
	for _, f := range a.HomeFiles {
		clean, err := api.CheckMirrorHomeRelPath(f.RelPath)
		if err != nil {
			return err
		}
		data, err := api.SanitizeMirrorHomeFileData(clean, f.Data)
		if err != nil {
			return err
		}
		if err := writeMirrorFileInRoot(root, clean, data, clampMirrorMode(f.Mode)); err != nil {
			return err
		}
	}
	name := api.CleanGitIdentityValue(a.GitUserName)
	email := api.CleanGitIdentityValue(a.GitUserEmail)
	if name != "" || email != "" {
		if err := writeMirroredGitConfig(root, name, email); err != nil {
			return err
		}
	}
	return nil
}

func clampMirrorMode(raw uint32) fs.FileMode {
	if raw&0o111 != 0 {
		return 0o700
	}
	return 0o600
}

func clearDirContentsInRoot(root *os.Root, dir string) error {
	fi, err := root.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("guest mirror: stat %s: %w", dir, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return nil
	}
	entries, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return fmt.Errorf("guest mirror: read dir %s: %w", dir, err)
	}
	for _, e := range entries {
		child := dir + "/" + e.Name()
		cfi, err := root.Lstat(child)
		if err != nil {
			continue
		}
		if cfi.IsDir() && cfi.Mode()&fs.ModeSymlink == 0 {
			if err := clearDirContentsInRoot(root, child); err != nil {
				return err
			}
		}
		_ = root.Remove(child)
	}
	return nil
}

func writeMirrorFileInRoot(root *os.Root, rel string, data []byte, mode fs.FileMode) error {
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := mkdirAllRoot(root, dir); err != nil {
			return err
		}
	}
	if fi, err := root.Lstat(rel); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("guest mirror: %s is not a regular file", rel)
	}
	tmp := rel + ".mirror-tmp"
	if err := root.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("guest mirror: write %s: %w", rel, err)
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return fmt.Errorf("guest mirror: install %s: %w", rel, err)
	}
	return nil
}

func writeMirroredGitConfig(root *os.Root, name, email string) error {
	var b strings.Builder
	b.WriteString("[user]\n")
	if name != "" {
		fmt.Fprintf(&b, "\tname = %s\n", strconv.Quote(name))
	}
	if email != "" {
		fmt.Fprintf(&b, "\temail = %s\n", strconv.Quote(email))
	}
	return writeMirrorFileInRoot(root, ".gitconfig", []byte(b.String()), 0o600)
}

// mergeTOMLGatewayConfig merges rendered gateway TOML (overlay) onto an
// existing mirrored user TOML config file (such as ~/.codex/config.toml).
// User preferences survive while gateway routing, sandbox_mode and provider
// settings always win and any accidental inline credential keys are stripped.
func mergeTOMLGatewayConfig(target string, overlay []byte) []byte {
	if !strings.HasSuffix(strings.ToLower(target), ".toml") {
		return overlay
	}
	clean := filepath.Clean(target)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return overlay
	}
	existing, err := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if err != nil || len(bytes.TrimSpace(existing)) == 0 {
		return overlay
	}
	var baseMap, overMap map[string]any
	if err := toml.Unmarshal(existing, &baseMap); err != nil || baseMap == nil {
		return overlay
	}
	if err := toml.Unmarshal(overlay, &overMap); err != nil || overMap == nil {
		return overlay
	}
	api.StripSensitiveTOMLKeys(baseMap)
	merged := deepMergeMaps(baseMap, overMap)
	out, err := toml.Marshal(merged)
	if err != nil {
		return overlay
	}
	return out
}

func deepMergeMaps(base, overlay map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overlay))
	maps.Copy(out, base)
	for k, ov := range overlay {
		if osub, ok := ov.(map[string]any); ok {
			if bsub, bok := out[k].(map[string]any); bok {
				out[k] = deepMergeMaps(bsub, osub)
				continue
			}
		}
		out[k] = ov
	}
	return out
}
