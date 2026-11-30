package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
)

// LauncherSlotInfo mirrors one slot status entry returned by the root-owned
// slot launcher's `slots` op (isolation spec 21.9).
type LauncherSlotInfo struct {
	Slot        string `json:"slot"`
	Index       int    `json:"index"`
	InUse       bool   `json:"in_use"`
	Session     string `json:"session,omitempty"`
	OwnerUID    int    `json:"owner_uid,omitempty"`
	Quarantined bool   `json:"quarantined,omitempty"`
}

// LauncherStartReq is the closed JSON request for op `start` (spec 21.9).
type LauncherStartReq struct {
	Op              string `json:"op"`
	Session         string `json:"session"`
	Driver          string `json:"driver"`
	VMM             string `json:"vmm"`
	Kernel          string `json:"kernel"`
	Tools           string `json:"tools"`
	Image           string `json:"image"`
	Agents          string `json:"agents"`
	ToolsRootHash   string `json:"tools_root_hash"`
	ToolsDataBlocks uint64 `json:"tools_data_blocks"`
	ImageRootHash   string `json:"image_root_hash"`
	ImageDataBlocks uint64 `json:"image_data_blocks"`
	CPUs            int    `json:"cpus"`
	MemoryMiB       int64  `json:"memory_mib"`
	DiskMaxGiB      int64  `json:"disk_max_gib"`
}

// LauncherResp is the single JSON line returned by /usr/local/libexec/<brand>/launch.
type LauncherResp struct {
	OK      bool               `json:"ok"`
	Code    string             `json:"code,omitempty"`
	Error   string             `json:"error,omitempty"`
	Version string             `json:"version,omitempty"`
	SHA256  string             `json:"sha256,omitempty"`
	Slot    string             `json:"slot,omitempty"`
	PID     int                `json:"pid,omitempty"`
	VMsDir  string             `json:"vms_dir,omitempty"`
	Cgroup  string             `json:"cgroup,omitempty"`
	Slots   []LauncherSlotInfo `json:"slots,omitempty"`
	Removed int                `json:"removed,omitempty"`
}

// Package-level seams replaced by unit tests.
var (
	separateAccountsActiveFunc = defaultSeparateAccountsActive
	launcherExecFunc           = defaultLauncherExec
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
	if !isRootOwnedPath(supply.LaunchInstallPath(), false) {
		return false
	}
	if !isRootOwnedPath(supply.SlotLocksDir(), true) || !isRootOwnedPath(supply.SlotStoreSHA256Dir(), true) {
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
	sudoBin := "/usr/bin/sudo"
	if _, err := os.Stat(sudoBin); err != nil {
		if p, lerr := exec.LookPath("sudo"); lerr == nil {
			sudoBin = p
		}
	}
	// Pass ZERO arguments to the launcher matching the sudoers "" rule (spec 14.4.6).
	cmd := exec.CommandContext(ctx, sudoBin, "-n", supply.LaunchInstallPath())
	lineWithNL := append(slices.Clone(reqLine), '\n')
	if payload != nil {
		cmd.Stdin = io.MultiReader(bytes.NewReader(lineWithNL), payload)
	} else {
		cmd.Stdin = bytes.NewReader(lineWithNL)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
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
	arg = label
	if label == "" {
		label = "this host"
		arg = "<host>"
	}
	return label, arg
}

// LauncherSlots queries the root-owned launcher for all 16 slot statuses.
func LauncherSlots(ctx context.Context) ([]LauncherSlotInfo, error) {
	resp, err := callLauncher(ctx, struct {
		Op string `json:"op"`
	}{Op: "slots"}, nil)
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
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// LauncherStore ensures the file at path (with expected lowercase sha256Hex)
// is present in the root-owned store (/var/lib/<brand>/store/sha256/<hex>).
func LauncherStore(ctx context.Context, path, sha256Hex string) error {
	if fi, err := os.Lstat(filepath.Join(supply.SlotStoreSHA256Dir(), sha256Hex)); err == nil && fi.Mode().IsRegular() {
		return nil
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
	resp, err := callLauncher(ctx, struct {
		Op     string `json:"op"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}{Op: "store", SHA256: sha256Hex, Size: fi.Size()}, f)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("The slot launcher refused storing %s: %s", sha256Hex[:min(12, len(sha256Hex))], resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherPrepare asks the root-owned launcher to create /var/lib/<brand>/vms/<id>/
// (02770 owner:callerGID) and record session ownership before first start so
// the login user can place a seeded ext4 disk at vms/<id>/session.disk.
func LauncherPrepare(ctx context.Context, sessionID string) (string, error) {
	resp, err := callLauncher(ctx, struct {
		Op      string `json:"op"`
		Session string `json:"session"`
	}{Op: "prepare", Session: sessionID}, nil)
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", UserError(api.CodeLauncherRefused, fmt.Sprintf("The slot launcher refused prepare for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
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
	dstRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return fmt.Errorf("open prepared slot vm dir %s: %w", vmsDir, err)
	}
	defer dstRoot.Close()

	tmpName := ".session.disk.seed.tmp"
	_ = dstRoot.Remove(tmpName)
	if err := cloneFileBetweenRoots(srcRoot, dstRoot, srcBase, tmpName, st, 0o660, nil); err != nil {
		_ = dstRoot.Remove(tmpName)
		return fmt.Errorf("copy seeded disk into slot vm dir: %w", err)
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
	req.Op = "start"
	resp, err := callLauncher(ctx, req, nil)
	label, arg := launcherHostLabels(hostName)
	if err != nil {
		return LauncherResp{}, UserError(api.CodeLauncherRefused,
			fmt.Sprintf("The slot launcher on %s refused the start: %v", label, err),
			brand.Name+" host doctor "+arg)
	}
	if !resp.OK {
		if resp.Code == api.CodeNoRoom {
			return LauncherResp{}, UserError(api.CodeNoRoom,
				fmt.Sprintf("%s has no free slot: %d sandboxes run under accounts of their own", label, supply.SlotCount),
				fmt.Sprintf("%s ls %s, then stop one", brand.Name, arg))
		}
		return LauncherResp{}, UserError(api.CodeLauncherRefused,
			fmt.Sprintf("The slot launcher on %s refused the start: %s", label, resp.Error),
			brand.Name+" host doctor "+arg)
	}
	return resp, nil
}

// LauncherKill stops the VMM for sessionID and frees its slot.
func LauncherKill(ctx context.Context, sessionID string) error {
	resp, err := callLauncher(ctx, struct {
		Op      string `json:"op"`
		Session string `json:"session"`
	}{Op: "kill", Session: sessionID}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("The slot launcher refused kill for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherCopy clones or copies one disk inside /var/lib/<brand>/vms/ for fork
// or checkpoints (spec 21.9).
func LauncherCopy(ctx context.Context, fromRef, toRef string) error {
	resp, err := callLauncher(ctx, struct {
		Op   string `json:"op"`
		From string `json:"from"`
		To   string `json:"to"`
	}{Op: "copy", From: fromRef, To: toRef}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("The slot launcher refused copy %s -> %s: %s", fromRef, toRef, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherDestroy kills any running VMM and removes /var/lib/<brand>/vms/<id>/
// and its ownership record.
func LauncherDestroy(ctx context.Context, sessionID string) error {
	resp, err := callLauncher(ctx, struct {
		Op      string `json:"op"`
		Session string `json:"session"`
	}{Op: "destroy", Session: sessionID}, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return UserError(api.CodeLauncherRefused, fmt.Sprintf("The slot launcher refused destroy for %s: %s", sessionID, resp.Error), brand.Name+" host doctor <host>")
	}
	return nil
}

// LauncherPrune removes unreferenced store files older than one hour.
func LauncherPrune(ctx context.Context, keep []string) (int, error) {
	if keep == nil {
		keep = []string{}
	}
	resp, err := callLauncher(ctx, struct {
		Op   string   `json:"op"`
		Keep []string `json:"keep"`
	}{Op: "prune", Keep: keep}, nil)
	if err != nil {
		return 0, err
	}
	if !resp.OK {
		return 0, UserError(api.CodeLauncherRefused, "The slot launcher refused prune: "+resp.Error, brand.Name+" host doctor <host>")
	}
	return resp.Removed, nil
}

// checkSlotAdmission enforces the 16-slot limit under place.lock when separate
// accounts are active (isolation spec 14.10.3, 21.9).
func checkSlotAdmission(m *Manifest) error {
	if !isMicroVM(m) || !SeparateAccountsActive() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	slots, err := LauncherSlots(ctx)
	if err != nil {
		label, arg := launcherHostLabels(m.HostName)
		return UserError(api.CodeLauncherRefused,
			fmt.Sprintf("The slot launcher on %s refused the start: %v", label, err),
			brand.Name+" host doctor "+arg)
	}
	free := 0
	for _, sl := range slots {
		if !sl.InUse && !sl.Quarantined {
			free++
		}
	}
	if free == 0 {
		total := len(slots)
		if total == 0 {
			total = supply.SlotCount
		}
		label, arg := launcherHostLabels(m.HostName)
		return UserError(api.CodeNoRoom,
			fmt.Sprintf("%s has no free slot: %d sandboxes run under accounts of their own", label, total),
			fmt.Sprintf("%s ls %s, then stop one", brand.Name, arg))
	}
	return nil
}
