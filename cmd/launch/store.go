package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/supply/digest"
)

var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

// lockStore coordinates store/start (shared lock) and prune (exclusive lock)
// through a root-owned flock in store/ so prune can never delete a digest
// while another session start is verifying or publishing its session record.
func lockStore(storeDir string, exclusive bool, timeout time.Duration, ops runtimeOps) (func(), error) {
	if timeout <= 0 {
		timeout = defaultLockTimeout
	}
	root, err := os.OpenRoot(storeDir)
	if err != nil {
		return nil, fmt.Errorf("open store dir: %w", err)
	}
	f, err := root.OpenFile(".store.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open store lock: %w", err)
	}
	_ = ops.ChownFile(f, 0, 0)
	if err := flockWithDeadline(f, exclusive, time.Now().Add(timeout), ops); err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("flock store: %w", err)
	}
	return func() {
		_ = ops.Unlock(f)
		_ = f.Close()
		_ = root.Close()
	}, nil
}

func readRootDirNames(root *os.Root) ([]string, error) {
	df, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory handle: %w", err)
	}
	names, rerr := df.Readdirnames(-1)
	_ = df.Close()
	if rerr != nil {
		return nil, fmt.Errorf("read directory entries: %w", rerr)
	}
	return names, nil
}

func handleStore(cfg Config, br *bufio.Reader, req storeRequest) response {
	ops := cfg.runtimeOps()
	if _, err := resolveCallerIdentity(cfg); err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}
	storeDir := cfg.storeDir()
	incomingDir := filepath.Join(storeDir, "incoming")
	shaDir := filepath.Join(storeDir, "sha256")

	inRoot, err := os.OpenRoot(incomingDir)
	if err != nil {
		return errResp(fmt.Sprintf("open store incoming dir: %v", err))
	}
	defer inRoot.Close()

	shaRoot, err := os.OpenRoot(shaDir)
	if err != nil {
		return errResp(fmt.Sprintf("open store sha256 dir: %v", err))
	}
	defer shaRoot.Close()

	tmpName := req.SHA256 + "." + randomHex8() + ".tmp"
	f, err := inRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errResp(fmt.Sprintf("stage store file: %v", err))
	}
	staged := false
	defer func() {
		_ = f.Close()
		if !staged {
			_ = inRoot.Remove(tmpName)
		}
	}()

	gotSHA, isELF, err := streamStorePayload(br, f, req.Size)
	if err != nil {
		return errResp(err.Error())
	}
	if gotSHA != req.SHA256 {
		return errResp(fmt.Sprintf("store digest mismatch: got %s, want %s", gotSHA, req.SHA256))
	}

	mode := os.FileMode(0o444)
	if isELF {
		mode = 0o555
	}
	if err := finalizeStoreFile(f, mode, ops); err != nil {
		return errResp(err.Error())
	}

	unlockStore, err := lockStore(storeDir, false, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer unlockStore()

	// If the verified digest is already present in sha256/, keep the existing
	// read-only inode intact, refresh its ModTime so prune grace resets, and
	// discard the staging file cleanly.
	if fi, serr := shaRoot.Lstat(req.SHA256); serr == nil && fi.Mode().IsRegular() {
		now := cfg.now()
		if cerr := shaRoot.Chtimes(req.SHA256, now, now); cerr != nil {
			return errResp(fmt.Sprintf("refresh store file timestamp %s: %v", req.SHA256, cerr))
		}
		_ = inRoot.Remove(tmpName)
		staged = true
		return response{OK: true, SHA256: req.SHA256}
	}

	storeRoot, err := os.OpenRoot(storeDir)
	if err != nil {
		return errResp(fmt.Sprintf("open store root: %v", err))
	}
	defer storeRoot.Close()
	if err := storeRoot.Rename(filepath.Join("incoming", tmpName), filepath.Join("sha256", req.SHA256)); err != nil {
		return errResp(fmt.Sprintf("move store file into place: %v", err))
	}
	staged = true
	if err := ops.DirFSync(shaRoot); err != nil {
		return errResp(fmt.Sprintf("fsync store sha256 dir: %v", err))
	}
	return response{OK: true, SHA256: req.SHA256}
}

func streamStorePayload(br *bufio.Reader, dst *os.File, wantSize int64) (shaHex string, isELF bool, err error) {
	h := sha256.New()
	var head [4]byte
	headN := 0
	buf := make([]byte, 128<<10)
	var written int64
	lr := io.LimitReader(br, wantSize+1)
	for {
		n, rerr := lr.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > wantSize {
				return "", false, errors.New("store stream exceeded declared size")
			}
			if headN < len(head) {
				take := min(len(head)-headN, n)
				copy(head[headN:], buf[:take])
				headN += take
			}
			if _, werr := h.Write(buf[:n]); werr != nil {
				return "", false, fmt.Errorf("hash store file: %w", werr)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return "", false, fmt.Errorf("write store file: %w", werr)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", false, fmt.Errorf("read store stream: %w", rerr)
		}
	}
	if written != wantSize {
		return "", false, fmt.Errorf("store stream truncated: got %d of %d bytes", written, wantSize)
	}
	return hex.EncodeToString(h.Sum(nil)), headN == len(elfMagic) && bytes.Equal(head[:], elfMagic), nil
}

func finalizeStoreFile(f *os.File, mode os.FileMode, ops runtimeOps) error {
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("chmod store file: %w", err)
	}
	if err := ops.ChownFile(f, 0, 0); err != nil {
		return fmt.Errorf("chown store file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync store file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close store file: %w", err)
	}
	return nil
}

func handlePrune(cfg Config, req pruneRequest) response {
	ops := cfg.runtimeOps()
	if _, err := resolveCallerIdentity(cfg); err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}
	unlockStore, err := lockStore(cfg.storeDir(), true, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer unlockStore()

	pinned := make(map[string]bool, len(req.Keep)+16)
	for _, d := range req.Keep {
		pinned[d] = true
	}

	// Protect every digest referenced by ANY session record (running or stopped,
	// across ALL login users; isolation spec 21.9).
	if err := collectAllSessionDigests(cfg.sessionsDir(), pinned); err != nil {
		return errResp(fmt.Sprintf("scan session records: %v", err))
	}

	shaDir := filepath.Join(cfg.storeDir(), "sha256")
	shaRoot, err := os.OpenRoot(shaDir)
	if err != nil {
		return errResp(fmt.Sprintf("open store sha256 dir: %v", err))
	}
	defer shaRoot.Close()

	names, err := readRootDirNames(shaRoot)
	if err != nil {
		return errResp(fmt.Sprintf("read store sha256 dir: %v", err))
	}
	cutoff := cfg.now().Add(-cfg.pruneGrace())
	removed := 0
	var firstRemoveErr error
	for _, name := range names {
		if !digest.IsLowerSHA256Hex(name) || pinned[name] {
			continue
		}
		fi, err := shaRoot.Lstat(name)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if !fi.ModTime().Before(cutoff) {
			continue
		}
		if err := shaRoot.Remove(name); err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstRemoveErr == nil {
				firstRemoveErr = fmt.Errorf("remove store file %s: %w", name, err)
			}
			continue
		}
		removed++
	}
	if ferr := ops.DirFSync(shaRoot); ferr != nil && firstRemoveErr == nil {
		firstRemoveErr = fmt.Errorf("fsync store sha256 dir: %w", ferr)
	}
	if firstRemoveErr != nil {
		return response{OK: false, Error: firstRemoveErr.Error(), Removed: removed}
	}
	return response{OK: true, Removed: removed}
}

func collectAllSessionDigests(sessionsDir string, dst map[string]bool) error {
	sessRoot, err := os.OpenRoot(sessionsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open sessions dir: %w", err)
	}
	defer sessRoot.Close()

	names, err := readRootDirNames(sessRoot)
	if err != nil {
		return fmt.Errorf("read sessions dir: %w", err)
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		raw, err := sessRoot.ReadFile(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Session was concurrently destroyed after ReadDir.
				continue
			}
			// Refuse to prune blindly if a session record cannot be read.
			return fmt.Errorf("read session record %s: %w", name, err)
		}
		var rec sessionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("decode session record %s: %w", name, err)
		}
		for _, d := range rec.Digests {
			if digest.IsLowerSHA256Hex(d) {
				dst[d] = true
			}
		}
	}
	return nil
}

// verifyStoreFiles checks that every digest required by start exists as a
// regular non-symlink file in store/sha256/ (and that vmm is executable).
func verifyStoreFiles(storeDir string, req startRequest) (vmm, kernel, tools, img, agents string, err error) {
	shaDir := filepath.Join(storeDir, "sha256")
	shaRoot, err := os.OpenRoot(shaDir)
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("open store sha256 dir: %w", err)
	}
	defer shaRoot.Close()

	check := func(label, digest string, wantExec bool) (string, error) {
		fi, err := shaRoot.Lstat(digest)
		if err != nil {
			return "", fmt.Errorf("store missing %s digest %s", label, digest)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("store %s digest %s is not a regular file", label, digest)
		}
		if wantExec && fi.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("store %s digest %s is not executable", label, digest)
		}
		return filepath.Join(shaDir, digest), nil
	}

	if vmm, err = check("vmm", req.VMM, true); err != nil {
		return "", "", "", "", "", err
	}
	if kernel, err = check("kernel", req.Kernel, false); err != nil {
		return "", "", "", "", "", err
	}
	if tools, err = check("tools", req.Tools, false); err != nil {
		return "", "", "", "", "", err
	}
	if img, err = check("image", req.Image, false); err != nil {
		return "", "", "", "", "", err
	}
	if agents, err = check("agents", req.Agents, false); err != nil {
		return "", "", "", "", "", err
	}
	return vmm, kernel, tools, img, agents, nil
}

func randomHex8() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return hex.EncodeToString(b[:])
}
