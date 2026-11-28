//go:build linux

package imagetest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

func lookTool(name string) (string, error) {
	if filepath.IsAbs(name) {
		if _, err := os.Stat(name); err == nil {
			return name, nil
		}
		return "", os.ErrNotExist
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		cand := filepath.Join(dir, name)
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", os.ErrNotExist
}

func mapSystemPath(p string) string {
	clean := filepath.ToSlash(filepath.Clean(p))
	clean = strings.TrimPrefix(clean, "/")
	for _, old := range []string{"bin/", "sbin/", "lib/", "lib64/"} {
		if strings.HasPrefix(clean, old) {
			return "usr/" + clean
		}
	}
	return clean
}

func copyFileToStage(stage, src, relDest string, copied map[string]bool) error {
	if copied["dst:"+relDest] {
		return nil
	}
	copied["dst:"+relDest] = true
	dst := filepath.Join(stage, filepath.FromSlash(relDest))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	mode := fs.FileMode(0o644)
	if fi.Mode()&0o111 != 0 {
		mode = 0o755
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	if closeErr := out.Close(); cerr == nil {
		cerr = closeErr
	}
	return cerr
}

func copySharedLibs(stage string, elfs []string, copied map[string]bool) error {
	if len(elfs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for i := 0; i < len(elfs); i += 32 {
		end := min(i+32, len(elfs))
		out, _ := exec.CommandContext(context.Background(), "ldd", elfs[i:end]...).CombinedOutput()
		for _, line := range bytes.Split(out, []byte("\n")) {
			fields := strings.Fields(string(line))
			var libPath string
			for idx, f := range fields {
				if f == "=>" && idx+1 < len(fields) && strings.HasPrefix(fields[idx+1], "/") {
					libPath = fields[idx+1]
					break
				}
			}
			if libPath == "" && len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
				libPath = fields[0]
			}
			if libPath == "" || seen[libPath] {
				continue
			}
			seen[libPath] = true
			if err := copyLibWithSymlink(stage, libPath, copied); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyLibWithSymlink(stage, libPath string, copied map[string]bool) error {
	real, err := filepath.EvalSymlinks(libPath)
	if err != nil {
		return nil //nolint:nilerr // skip unresolved optional library links
	}
	if err := copyFileToStage(stage, real, mapSystemPath(libPath), copied); err != nil {
		return err
	}
	if mapSystemPath(real) != mapSystemPath(libPath) {
		if err := copyFileToStage(stage, real, mapSystemPath(real), copied); err != nil {
			return err
		}
	}
	return nil
}

func copyPythonStdlib(stage string, copied map[string]bool, addELF func(string)) error {
	out, err := exec.CommandContext(context.Background(), "python3", "-c", "import sysconfig; print(sysconfig.get_path('stdlib')); print(sysconfig.get_path('platstdlib'))").Output()
	if err != nil {
		return nil //nolint:nilerr // python3 absent on host; caller skips python tests
	}
	dirs := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		d := strings.TrimSpace(line)
		if d != "" && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	for _, rootDir := range dirs {
		if err := copyDirFiltered(stage, rootDir, copied, addELF, func(rel string, d fs.DirEntry) bool {
			if d.IsDir() {
				base := d.Name()
				if base == "__pycache__" || base == "test" || base == "tests" || base == "idlelib" || base == "tkinter" || base == "turtledemo" || base == "ensurepip" {
					return false
				}
			}
			return true
		}); err != nil {
			return err
		}
	}
	return nil
}

func copyGitCore(stage string, copied map[string]bool, addELF func(string)) error {
	out, err := exec.CommandContext(context.Background(), "git", "--exec-path").Output()
	if err != nil {
		return nil //nolint:nilerr // git absent on host; caller skips git tests
	}
	execDir := strings.TrimSpace(string(out))
	if execDir == "" {
		return nil
	}
	return copyDirFiltered(stage, execDir, copied, addELF, func(_ string, _ fs.DirEntry) bool { return true })
}

func copyDirFiltered(stage, srcRoot string, copied map[string]bool, addELF func(string), keep func(rel string, d fs.DirEntry) bool) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil //nolint:nilerr // skip unreadable host system files in test rootfs builder
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return nil //nolint:nilerr // unreachable for WalkDir paths under srcRoot
		}
		if rel != "." && !keep(rel, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		return copyDirEntry(stage, p, d, copied, addELF)
	})
}

func copyDirEntry(stage, p string, d fs.DirEntry, copied map[string]bool, addELF func(string)) error {
	destRel := mapSystemPath(p)
	if d.IsDir() {
		return os.MkdirAll(filepath.Join(stage, filepath.FromSlash(destRel)), 0o755)
	}
	if d.Type()&os.ModeSymlink != 0 {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil //nolint:nilerr // skip dangling host symlinks in test rootfs builder
		}
		fi, err := os.Stat(real)
		if err != nil || fi.IsDir() {
			return nil //nolint:nilerr // skip non-file symlink targets
		}
		if strings.HasSuffix(real, ".so") || strings.Contains(filepath.Base(real), ".so.") {
			addELF(real)
		}
		return copyFileToStage(stage, real, destRel, copied)
	}
	if d.Type().IsRegular() {
		if strings.HasSuffix(p, ".so") || strings.Contains(d.Name(), ".so.") || (strings.Contains(p, "git-core") && !strings.Contains(d.Name(), ".")) {
			addELF(p)
		}
		return copyFileToStage(stage, p, destRel, copied)
	}
	return nil
}

func sealDirReadOnly(dir string) error {
	var dirs []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		mode := fs.FileMode(0o444)
		if info.Mode()&0o111 != 0 {
			mode = 0o555
		}
		return os.Chmod(p, mode)
	})
	if err != nil {
		return err
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if err := os.Chmod(d, 0o555); err != nil {
			return err
		}
	}
	return nil
}

// cloneReadOnlyTree duplicates src (sealed read-only) into dst using hard links
// when possible (instant on the same filesystem) and falling back to file copy.
func cloneReadOnlyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.Link(p, target); err == nil {
			return nil
		} else if errors.Is(err, os.ErrExist) {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, in)
		if closeErr := out.Close(); cerr == nil {
			cerr = closeErr
		}
		return cerr
	})
	if err != nil {
		return err
	}
	return sealDirReadOnly(dst)
}
