package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

// LauncherSlotInfo aliases the canonical slot status entry in internal/supply/launch.
type LauncherSlotInfo = launch.SlotInfo

// LauncherStartReq aliases the canonical `start` wire request in internal/supply/launch.
type LauncherStartReq = launch.StartRequest

// LauncherResp aliases the canonical launcher JSON reply in internal/supply/launch.
type LauncherResp = launch.Response

// Package-level seams replaced by unit tests.
var (
	separateAccountsActiveFunc = defaultSeparateAccountsActive
	launcherExecFunc           = defaultLauncherExec
	launcherSudoPath           = "/usr/bin/sudo"
	launcherStoreDirFunc       = launch.SlotStoreSHA256Dir
	launcherNowFunc            = time.Now
)

const (
	launcherMaxStdoutBytes  = 1 << 20 // 1 MiB cap for launcher JSON reply
	launcherMaxStderrBytes  = 64 << 10
	launcherWaitDelay       = 5 * time.Second
	launcherStoreRefreshAge = pruneGrace / 2
)

// SetSeparateAccountsForTest overrides SeparateAccountsActive and launcher
// invocation for unit tests, returning a restore function.
func SetSeparateAccountsForTest(active bool, execFn func(ctx context.Context, reqLine []byte, payload io.Reader) (LauncherResp, error)) func() {
	oldActive := separateAccountsActiveFunc
	oldExec := launcherExecFunc
	separateAccountsActiveFunc = func() bool { return active }
	if execFn != nil {
		launcherExecFunc = execFn
	}
	return func() {
		separateAccountsActiveFunc = oldActive
		launcherExecFunc = oldExec
	}
}

// SeparateAccountsActive reports whether this host has opted into separate
// slot accounts (both `launcher` and `slots` root steps applied, root-owned
// launcher binary and store present). Always false by default (ADR 0043).
func SeparateAccountsActive() bool {
	return separateAccountsActiveFunc()
}

func defaultSeparateAccountsActive() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if !isRootOwnedPath(launch.InstallPath(), false) {
		return false
	}
	if !isRootOwnedPath(launch.SlotLocksDir(), true) || !isRootOwnedPath(launch.SlotStoreSHA256Dir(), true) {
		return false
	}
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.Username) == "" {
		return false
	}
	steps := readAppliedRootSteps(u.Username)
	return slices.Contains(steps, "launcher") && slices.Contains(steps, "slots")
}

func defaultLauncherExec(ctx context.Context, reqLine []byte, payload io.Reader) (LauncherResp, error) {
	sudoBin := launcherSudoPath
	if !filepath.IsAbs(sudoBin) {
		return LauncherResp{}, fmt.Errorf("slot launcher sudo path %q must be absolute", sudoBin)
	}
	if st, err := os.Stat(sudoBin); err != nil || st.IsDir() {
		return LauncherResp{}, fmt.Errorf("slot launcher requires %s: %w", sudoBin, err)
	}
	// Pass ZERO arguments to the launcher matching the sudoers "" rule (spec 14.4.6).
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, sudoBin, "-n", launch.InstallPath())
	cmd.WaitDelay = launcherWaitDelay
	lineWithNL := append(slices.Clone(reqLine), '\n')
	if payload != nil {
		cmd.Stdin = io.MultiReader(bytes.NewReader(lineWithNL), payload)
	} else {
		cmd.Stdin = bytes.NewReader(lineWithNL)
	}
	stdout := newCappedBuffer(launcherMaxStdoutBytes, cancel)
	stderr := newCappedBuffer(launcherMaxStderrBytes, nil)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if stdout.Overflowed() {
		return LauncherResp{}, fmt.Errorf("slot launcher reply exceeded %d bytes", launcherMaxStdoutBytes)
	}
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) > 0 {
		var resp LauncherResp
		if jerr := json.Unmarshal(raw, &resp); jerr == nil {
			return resp, nil
		}
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return LauncherResp{}, fmt.Errorf("slot launcher failed: %s", msg)
	}
	return LauncherResp{}, fmt.Errorf("slot launcher returned unreadable reply %q", string(raw))
}

func callLauncher(ctx context.Context, req any, payload io.Reader) (LauncherResp, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return LauncherResp{}, fmt.Errorf("encode launcher request: %w", err)
	}
	return launcherExecFunc(ctx, line, payload)
}

func launcherHostLabels(hostName string) (label, arg string) {
	label = strings.TrimSpace(hostName)
	if label == "" {
		return "this host", "<host>"
	}
	return label, api.ShellQuote(api.CleanText(label, 120))
}

// LauncherSlots queries the root-owned launcher for all 16 slot statuses.
func LauncherSlots(ctx context.Context) ([]LauncherSlotInfo, error) {
	resp, err := callLauncher(ctx, launch.SlotsRequest{Op: launch.OpSlots}, nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("slot launcher slots: %s", resp.Error)
	}
	return resp.Slots, nil
}

// FileSHA256 returns the lowercase SHA-256 hex digest and byte size of path.
func FileSHA256(path string) (string, int64, error) {
	return supply.FileDigest(path)
}

// LauncherStore ensures the file at path (with expected lowercase sha256Hex)
// is present in the root-owned store (/var/lib/<brand>/store/sha256/<hex>).
func LauncherStore(ctx context.Context, path, sha256Hex string) error {
	norm, ok := api.NormalizeSHA256Hex(sha256Hex)
	if !ok {
		return UserError("bad_value", fmt.Sprintf("invalid SHA-256 digest %q", sha256Hex),
			"Pass a 64-character hexadecimal SHA-256 digest.")
	}
	sha256Hex = norm
	if fi, err := os.Lstat(filepath.Join(launcherStoreDirFunc(), sha256Hex)); err == nil && fi.Mode().IsRegular() {
		// Only skip OpStore when the cached object's mtime is well inside
		// cmd/launch's 1-hour prune grace window; older entries go through
		// OpStore so cmd/launch refreshes their mtime under .store.lock.
		age := launcherNowFunc().Sub(fi.ModTime())
		if age >= 0 && age < launcherStoreRefreshAge {
			return nil
		}
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("open store input %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat store input %s: %w", path, err)
	}
	resp, err := callLauncher(ctx, launch.StoreRequest{Op: launch.OpStore, SHA256: sha256Hex, Size: fi.Size()}, f)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("the slot launcher refused storing %s: %s", sha256Hex[:min(12, len(sha256Hex))], resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherPrepare asks the root-owned launcher to create /var/lib/<brand>/vms/<id>/
// (02770 owner:callerGID) and record session ownership before first start so
// the login user can place a seeded ext4 disk at vms/<id>/session.disk.
func LauncherPrepare(ctx context.Context, sessionID string) (string, error) {
	resp, err := callLauncher(ctx, launch.SessionRequest{Op: launch.OpPrepare, Session: sessionID}, nil)
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", UserError(api.CodeLauncherRefused, fmt.Sprintf("the slot launcher refused prepare for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
	}
	if strings.TrimSpace(resp.VMsDir) == "" {
		return filepath.Join(slotVMsDirFunc(), sessionID), nil
	}
	return resp.VMsDir, nil
}

// ImportSeededSlotDisk moves a login-user-seeded microvm session disk from
// paths.SessionDisk(sessionID) into /var/lib/<brand>/vms/<id>/session.disk
// (via LauncherPrepare + os.Root + FICLONE/sparse copy + atomic rename) so
// seeded git repos, workspace copies and conversations reach separate-account
// microVMs without entering the shared store. It is a no-op if no local seeded
// disk exists.
func ImportSeededSlotDisk(ctx context.Context, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	srcPath := paths.SessionDisk(sessionID)
	srcDir, srcBase := filepath.Dir(srcPath), filepath.Base(srcPath)
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open session dir for seeded disk: %w", err)
	}
	defer srcRoot.Close()

	st, err := srcRoot.Lstat(srcBase)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat seeded disk %s: %w", srcPath, err)
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 {
		return fmt.Errorf("seeded disk %s is not a non-empty regular file", srcPath)
	}

	vmsDir, err := LauncherPrepare(ctx, sessionID)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dstRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return fmt.Errorf("open prepared slot vm dir %s: %w", vmsDir, err)
	}
	defer dstRoot.Close()

	tmpName := ".session.disk.seed.tmp"
	_ = dstRoot.Remove(tmpName)
	if err := cloneFileBetweenRoots(srcRoot, dstRoot, srcBase, tmpName, st, 0o660, ctx.Err); err != nil {
		_ = dstRoot.Remove(tmpName)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("copy seeded disk into slot vm dir: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = dstRoot.Remove(tmpName)
		return err
	}
	if err := dstRoot.Rename(tmpName, "session.disk"); err != nil {
		_ = dstRoot.Remove(tmpName)
		return fmt.Errorf("commit seeded slot disk: %w", err)
	}
	_ = srcRoot.Remove(srcBase)
	return nil
}

// LauncherStart asks the root-owned launcher to allocate a slot and start the
// sandbox VMM as that slot account (spec 21.9).
func LauncherStart(ctx context.Context, req LauncherStartReq, hostName string) (LauncherResp, error) {
	req.Op = launch.OpStart
	resp, err := callLauncher(ctx, req, nil)
	label, arg := launcherHostLabels(hostName)
	if err != nil {
		return LauncherResp{}, UserError(api.CodeLauncherRefused,
			fmt.Sprintf("the slot launcher on %s refused the start: %v", label, err),
			brand.Name+" host doctor "+arg)
	}
	if !resp.OK {
		if resp.Code == api.CodeNoRoom {
			return LauncherResp{}, UserError(api.CodeNoRoom,
				fmt.Sprintf("%s has no free slot: %d sandboxes run under accounts of their own", label, launch.SlotCount),
				fmt.Sprintf("List sessions with `%s ls %s` and stop one.", brand.Name, arg))
		}
		return LauncherResp{}, UserError(api.CodeLauncherRefused,
			fmt.Sprintf("the slot launcher on %s refused the start: %s", label, resp.Error),
			brand.Name+" host doctor "+arg)
	}
	return resp, nil
}

// LauncherKill stops the VMM for sessionID and frees its slot.
func LauncherKill(ctx context.Context, sessionID string) error {
	resp, err := callLauncher(ctx, launch.SessionRequest{Op: launch.OpKill, Session: sessionID}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("the slot launcher refused kill for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherCopy clones or copies one disk inside /var/lib/<brand>/vms/ for fork
// or checkpoints (spec 21.9).
func LauncherCopy(ctx context.Context, fromRef, toRef string) error {
	resp, err := callLauncher(ctx, launch.CopyRequest{Op: launch.OpCopy, From: fromRef, To: toRef}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("the slot launcher refused copy %s -> %s: %s", fromRef, toRef, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherDestroy kills any running VMM and removes /var/lib/<brand>/vms/<id>/
// and its ownership record.
func LauncherDestroy(ctx context.Context, sessionID string) error {
	resp, err := callLauncher(ctx, launch.SessionRequest{Op: launch.OpDestroy, Session: sessionID}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("the slot launcher refused destroy for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherPrune removes unreferenced store files older than one hour.
func LauncherPrune(ctx context.Context, keep []string) (int, error) {
	if keep == nil {
		keep = []string{}
	}
	resp, err := callLauncher(ctx, launch.PruneRequest{Op: launch.OpPrune, Keep: keep}, nil)
	if err != nil {
		return 0, err
	}
	if !resp.OK {
		return 0, UserError(api.CodeLauncherRefused, "the slot launcher refused prune: "+resp.Error, brand.Name+" host doctor <host>")
	}
	return resp.Removed, nil
}

// usesOwnAccountSlot reports whether m consumes a separate-account launcher slot.
func usesOwnAccountSlot(m *Manifest) bool {
	return m != nil && m.SandboxOf == "" && isMicroVM(m) && m.Wall != nil && m.Wall.OwnAccount
}

// checkSlotAdmission enforces the 16-slot limit under place.lock when separate
// accounts are active (isolation spec 14.10.3, 21.9).
func checkSlotAdmission(m *Manifest) error {
	if !usesOwnAccountSlot(m) || !SeparateAccountsActive() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	slots, err := LauncherSlots(ctx)
	if err != nil {
		label, arg := launcherHostLabels(m.HostName)
		return UserError(api.CodeLauncherRefused,
			fmt.Sprintf("the slot launcher on %s refused the start: %v", label, err),
			brand.Name+" host doctor "+arg)
	}
	liveSessions := make(map[string]bool, len(slots))
	free := 0
	for _, sl := range slots {
		if sl.InUse && sl.Session != "" {
			liveSessions[sl.Session] = true
		}
		if !sl.InUse && !sl.Quarantined {
			free++
		}
	}
	reserved, serr := reservedStartingSlotCount(BootID(), m.ID, time.Now().UTC(), liveSessions)
	if serr != nil {
		label, arg := launcherHostLabels(m.HostName)
		return UserError(api.CodeLauncherRefused,
			fmt.Sprintf("cannot inspect reserved session slots on %s: %v", label, serr),
			brand.Name+" host doctor "+arg)
	}
	free -= reserved
	if free <= 0 {
		total := len(slots)
		if total == 0 {
			total = launch.SlotCount
		}
		label, arg := launcherHostLabels(m.HostName)
		return UserError(api.CodeNoRoom,
			fmt.Sprintf("%s has no free slot: %d sandboxes run under accounts of their own", label, total),
			fmt.Sprintf("List sessions with `%s ls %s` and stop one.", brand.Name, arg))
	}
	return nil
}

// reservedStartingSlotCount counts admitted StateStarting separate-account
// microVM manifests (excluding excludeID and sessions already assigned a live
// slot in liveSessions) still within startingReservationWindow. It fails closed
// when SessionsDir or an existing session manifest cannot be read.
func reservedStartingSlotCount(boot, excludeID string, now time.Time, liveSessions map[string]bool) (int, error) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read sessions directory: %w", err)
	}
	reserved := 0
	var scanErrs []error
	for _, e := range entries {
		if !e.IsDir() || e.Name() == excludeID || liveSessions[e.Name()] {
			continue
		}
		other, lerr := LoadManifest(e.Name())
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			scanErrs = append(scanErrs, fmt.Errorf("session %s: %w", e.Name(), lerr))
			continue
		}
		if !usesOwnAccountSlot(other) {
			continue
		}
		if other.Status.State != StateStarting || !countsTowardAdmission(other, boot, now) {
			continue
		}
		reserved++
	}
	return reserved, errors.Join(scanErrs...)
}
