package guest

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
)

var errLayerNotRegular = errNotRegularFile

const (
	// Spec 21.3 step 2 caps the changes list at 100,000 paths and 8 MiB.
	maxChangesPaths         = 100_000
	maxChangesTotalBytes    = 8 << 20
	maxChangesPageBytes     = 2 << 20
	changesEnvelopeOverhead = 512
)

// jsonStringCost returns a tight conservative upper bound on the UTF-8 byte
// length encoding/json writes for s (including surrounding quotes and one
// trailing comma), accounting for 6-byte \u00XX escapes on control bytes and
// HTML characters (<, >, &) and worst-case expansion of non-ASCII bytes.
func jsonStringCost(s string) int {
	n := 3 // two quotes + comma separator
	for i := range len(s) {
		c := s[i]
		switch {
		case c < 0x20 || c == '<' || c == '>' || c == '&':
			n += 6
		case c == '"' || c == '\\':
			n += 2
		case c >= 0x80:
			n += 3
		default:
			n++
		}
	}
	return n
}

func (r *runner) collectChanges(a ChangesReq) ChangesResp {
	all, truncated := r.scanChangedPaths(a.GuestHome)
	if a.Offset < 0 || a.Offset >= len(all) {
		return ChangesResp{Truncated: truncated}
	}
	maxEntries := a.MaxEntries
	if maxEntries <= 0 || maxEntries > maxChangesPaths {
		maxEntries = maxChangesPaths
	}
	var (
		page  []string
		bytes = changesEnvelopeOverhead
		i     = a.Offset
	)
	for ; i < len(all) && len(page) < maxEntries; i++ {
		cost := jsonStringCost(all[i])
		if len(page) > 0 && bytes+cost > maxChangesPageBytes {
			break
		}
		page = append(page, all[i])
		bytes += cost
	}
	resp := ChangesResp{
		Paths:     page,
		Truncated: truncated,
	}
	if i < len(all) {
		resp.NextOffset = i
	}
	return resp
}

func (r *runner) scanChangedPaths(reqHome string) (paths []string, truncated bool) {
	seen := map[string]bool{}
	totalBytes := 0
	addPath := func(p string) bool {
		if seen[p] {
			return true
		}
		cost := len(p) + 4
		if len(paths) >= maxChangesPaths || totalBytes+cost > maxChangesTotalBytes {
			truncated = true
			return false
		}
		seen[p] = true
		paths = append(paths, p)
		totalBytes += cost
		return true
	}

	if upper := strings.TrimSpace(r.opts.OverlayUpper); upper != "" {
		walkUpperChanges(upper, addPath)
	}
	if r.opts.MicroVM && !truncated {
		r.walkMicroVMHomeChanges(reqHome, addPath)
	}
	slices.Sort(paths)
	return paths, truncated
}

func walkUpperChanges(upper string, addPath func(string) bool) {
	root := filepath.Clean(upper)
	_ = filepath.WalkDir(root, func(hostPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // best-effort walk skips vanished or unreadable overlay entries
		}
		rel, rerr := filepath.Rel(root, hostPath)
		if rerr != nil || rel == "." {
			return nil //nolint:nilerr // root or unresolvable relative path is skipped
		}
		fi, lerr := os.Lstat(hostPath)
		if lerr != nil {
			return nil //nolint:nilerr // entry vanished between readdir and lstat
		}
		if isOverlayWhiteout(fi) || fi.IsDir() {
			return nil
		}
		if !addPath("/" + filepath.ToSlash(rel)) {
			return fs.SkipAll
		}
		return nil
	})
}

// walkMicroVMHomeChanges walks the microvm's fresh tmpfs guest HOME so changes
// like ~/.bashrc, ~/.gitconfig or ~/.local/bin/* are reported alongside the
// root overlay upperdir. Excluded home folders (StateDirs, CacheDirs, private
// dirs, workspace, LoginFiles) are skipped.
func (r *runner) walkMicroVMHomeChanges(reqHome string, addPath func(string) bool) {
	exCfg := r.layerExcludeConfig(LayerHeader{GuestHome: reqHome})
	rootDir := r.opts.SaveRootDir
	if rootDir == "" {
		rootDir = "/"
	}
	home := exCfg.GuestHome
	if home == "" {
		home = api.DefaultGuestHome
	}
	homeHost := filepath.Join(rootDir, filepath.FromSlash(strings.TrimPrefix(home, "/")))
	if _, err := os.Stat(homeHost); err != nil {
		return
	}
	ex := image.NewSaveExcluder(exCfg)
	_ = filepath.WalkDir(homeHost, func(hostPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // best-effort walk skips vanished or unreadable home entries
		}
		rel, rerr := filepath.Rel(rootDir, hostPath)
		if rerr != nil || rel == "." {
			return nil //nolint:nilerr // root or unresolvable relative path is skipped
		}
		guestPath := "/" + filepath.ToSlash(rel)
		if _, excluded := ex.Match(guestPath); excluded {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, lerr := os.Lstat(hostPath)
		if lerr != nil || fi.IsDir() {
			return nil //nolint:nilerr // entry vanished between readdir and lstat, or is a directory
		}
		if !addPath(guestPath) {
			return fs.SkipAll
		}
		return nil
	})
}

func (r *runner) layerExcludeConfig(hdr LayerHeader) image.SaveExcludeConfig {
	r.mu.Lock()
	guestHome := r.guestHome
	wsGuest := r.workspaceGuest
	cacheDirs := slices.Clone(r.cacheDirs)
	r.mu.Unlock()

	if hdr.GuestHome != "" {
		guestHome = hdr.GuestHome
	}
	if guestHome == "" && r.opts.GuestHome != "" {
		guestHome = r.opts.GuestHome
	}
	if guestHome == "" && r.opts.MicroVM {
		guestHome = api.DefaultGuestHome
	}
	if guestHome == "" {
		guestHome = guestHomeDir()
	}
	if hdr.WorkspaceGuest != "" {
		wsGuest = hdr.WorkspaceGuest
	}
	if wsGuest == "" {
		wsGuest = "/work"
	}
	if len(hdr.CacheDirs) > 0 {
		cacheDirs = append(cacheDirs, hdr.CacheDirs...)
	}
	return image.SaveExcludeConfig{
		GuestHome:      guestHome,
		WorkspaceGuest: wsGuest,
		StateDirs:      slices.Clone(hdr.StateDirs),
		CacheDirs:      cacheDirs,
		DecoyPaths:     slices.Clone(hdr.DecoyPaths),
	}
}

func (r *runner) syncForLayer() {
	if r.opts.SaveSyncFunc != nil {
		r.opts.SaveSyncFunc()
		return
	}
	syncGuestFS()
}

// serveLayer handles a link.KindLayer stream (spec 10.2, 21.3): it syncs guest
// filesystems and streams the merged guest root as a PAX tar archive, omitting
// /proc, /sys, /dev and all paths excluded by spec 21.3.
func (r *runner) serveLayer(ctx context.Context, st *link.Stream) {
	defer st.Close()
	stop := context.AfterFunc(ctx, func() { _ = st.CloseRefused() })
	defer stop()

	var hdr LayerHeader
	_ = st.Header(&hdr)
	r.syncForLayer()

	exCfg := r.layerExcludeConfig(hdr)
	rootDir := r.opts.SaveRootDir
	if rootDir == "" {
		rootDir = "/"
	}
	rootDir = filepath.Clean(rootDir)

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		_ = st.CloseRefused()
		return
	}
	defer root.Close()

	ex := image.NewSaveExcluder(exCfg)
	tw := tar.NewWriter(st)
	seenInodes := map[devInoKey]string{}
	copyBuf := make([]byte, 32<<10)

	walkErr := filepath.WalkDir(rootDir, func(hostPath string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, rerr := filepath.Rel(rootDir, hostPath)
		if rerr != nil || rel == "." {
			if err != nil {
				return fmt.Errorf("walk %s: %w", rootDir, err)
			}
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		guestPath := "/" + relSlash
		if _, excluded := ex.Match(guestPath); excluded {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("walk %s: %w", relSlash, err)
		}
		return writeLayerTarEntry(tw, root, relSlash, seenInodes, copyBuf)
	})
	if walkErr != nil || ctx.Err() != nil {
		_ = st.CloseRefused()
		return
	}
	_ = tw.Close()
}

func writeLayerTarEntry(tw *tar.Writer, root *os.Root, relSlash string, seenInodes map[devInoKey]string, copyBuf []byte) error {
	fi, err := root.Lstat(relSlash)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", relSlash, err)
	}
	mode := fi.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		target, err := root.Readlink(relSlash)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("readlink %s: %w", relSlash, err)
		}
		hdr, err := tar.FileInfoHeader(fi, target)
		if err != nil {
			return nil //nolint:nilerr // skip entries archive/tar cannot represent
		}
		hdr.Name = relSlash
		hdr.Format = tar.FormatPAX
		fillTarOwnership(hdr, fi)
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("write symlink tar header %s: %w", relSlash, err)
		}
		return nil
	case fi.IsDir():
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return nil //nolint:nilerr // skip entries archive/tar cannot represent
		}
		hdr.Name = relSlash + "/"
		hdr.Format = tar.FormatPAX
		fillTarOwnership(hdr, fi)
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("write dir tar header %s: %w", relSlash, err)
		}
		return nil
	case mode.IsRegular():
		return writeLayerRegularFile(tw, root, relSlash, seenInodes, copyBuf)
	default:
		// Skip sockets, device nodes and named pipes.
		return nil
	}
}

func writeLayerRegularFile(tw *tar.Writer, root *os.Root, relSlash string, seenInodes map[devInoKey]string, copyBuf []byte) error {
	f, curFI, err := openRootRegularNoFollow(root, relSlash)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errLayerNotRegular) {
			return nil
		}
		return fmt.Errorf("open layer file %s: %w", relSlash, err)
	}
	defer f.Close()

	// Derive both hard-link identity and archive metadata from the opened file
	// descriptor so an atomic replacement between Lstat and open can never bind
	// an old inode key to the replacement's bytes.
	key, multiLink := statHardLink(curFI)
	if multiLink {
		if first, ok := seenInodes[key]; ok {
			hdr, err := tar.FileInfoHeader(curFI, "")
			if err != nil {
				return nil
			}
			hdr.Name = relSlash
			hdr.Typeflag = tar.TypeLink
			hdr.Linkname = first
			hdr.Size = 0
			hdr.Format = tar.FormatPAX
			fillTarOwnership(hdr, curFI)
			if err := tw.WriteHeader(hdr); err != nil {
				return fmt.Errorf("write hardlink tar header %s: %w", relSlash, err)
			}
			return nil
		}
	}
	hdr, err := tar.FileInfoHeader(curFI, "")
	if err != nil {
		return nil
	}
	hdr.Name = relSlash
	hdr.Format = tar.FormatPAX
	fillTarOwnership(hdr, curFI)
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write file tar header %s: %w", relSlash, err)
	}
	if curFI.Size() > 0 {
		n, err := io.CopyBuffer(tw, io.LimitReader(f, curFI.Size()), copyBuf)
		if err != nil {
			return fmt.Errorf("write file tar body %s: %w", relSlash, err)
		}
		if n != curFI.Size() {
			return fmt.Errorf("write file tar body %s: %w", relSlash, io.ErrUnexpectedEOF)
		}
		dropFileCache(f)
	}
	if multiLink {
		seenInodes[key] = relSlash
	}
	return nil
}
