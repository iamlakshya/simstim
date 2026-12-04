package guest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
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
		data, err := sandbox.SanitizeMirrorHomeFileData(clean, f.Data)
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
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("guest mirror: stat %s: %w", child, err)
		}
		if cfi.IsDir() && cfi.Mode()&fs.ModeSymlink == 0 {
			if err := clearDirContentsInRoot(root, child); err != nil {
				return err
			}
		}
		if err := root.Remove(child); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("guest mirror: remove %s: %w", child, err)
		}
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
	if err := writeAtomicRootFile(root, rel, data, mode); err != nil {
		return fmt.Errorf("guest mirror: %s: %w", rel, err)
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

const maxGatewayConfigBytes = api.MaxMirrorHomeFileBytes

// mergeTOMLGatewayConfig merges rendered gateway TOML (overlay) onto an
// existing mirrored user TOML config file (such as ~/.codex/config.toml).
// User preferences survive while gateway routing, sandbox_mode and provider
// settings always win and any accidental inline credential keys are stripped.
// An absent file or empty file uses overlay directly; unreadable, oversized, or
// malformed existing TOML fails closed instead of silently overwriting the user's file.
func mergeTOMLGatewayConfig(homeDir, target string, overlay []byte) ([]byte, error) {
	if !strings.HasSuffix(strings.ToLower(target), ".toml") {
		return overlay, nil
	}
	clean := filepath.Clean(target)
	root, err := openExistingDirNoFollow(homeDir, filepath.Dir(clean))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return overlay, nil
		}
		return nil, fmt.Errorf("open gateway config folder for %s: %w", clean, err)
	}
	defer func() { _ = root.Close() }()

	f, _, err := openRootRegularNoFollow(root, filepath.Base(clean))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return overlay, nil
		}
		return nil, fmt.Errorf("read existing gateway config %s: %w", clean, err)
	}
	existing, err := io.ReadAll(io.LimitReader(f, maxGatewayConfigBytes+1))
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("read existing gateway config %s: %w", clean, err)
	}
	if len(existing) > maxGatewayConfigBytes {
		return nil, fmt.Errorf("existing gateway config %s exceeds %d-byte limit", clean, maxGatewayConfigBytes)
	}
	if len(bytes.TrimSpace(existing)) == 0 {
		return overlay, nil
	}
	var baseMap, overMap map[string]any
	if err := toml.Unmarshal(existing, &baseMap); err != nil {
		return nil, fmt.Errorf("parse existing gateway config %s: %w", clean, err)
	}
	if baseMap == nil {
		baseMap = map[string]any{}
	}
	if err := toml.Unmarshal(overlay, &overMap); err != nil {
		return nil, fmt.Errorf("parse gateway overlay for %s: %w", clean, err)
	}
	if overMap == nil {
		overMap = map[string]any{}
	}
	sandbox.StripSensitiveTOMLKeys(baseMap)
	merged := deepMergeMaps(baseMap, overMap)
	out, err := toml.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("encode merged gateway config %s: %w", clean, err)
	}
	return out, nil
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
