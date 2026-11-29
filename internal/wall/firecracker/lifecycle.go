package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

// RuntimeBundle holds the resolved Firecracker VMM, shared Kata guest kernel
// and verified dm-verity tools image needed to boot a Firecracker microvm.
type RuntimeBundle struct {
	Label  string
	VMM    string
	Kernel string
	Tools  chv.DiskVerity
	Files  []string
}

// OpenedSandbox represents a running Firecracker microvm opened by session ID
// via its API socket (Driver.Open).
type OpenedSandbox struct {
	id          string
	client      *Client
	apiSocket   string
	vsockSocket string
	configPath  string
}

func openSandbox(ctx context.Context, id string) (wall.Sandbox, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("firecracker open: missing session ID. Try: pass a valid session ID")
	}
	apiSock := paths.VMMSocket(id)
	vsockSock := paths.VsockSocket(id)
	if _, err := os.Stat(apiSock); err != nil {
		return nil, fmt.Errorf("microvm %s is not running (no VMM socket at %s). Try: wake it with attach or resume", id, apiSock)
	}
	cl := NewClient(apiSock, TransportMMIO)
	if _, err := cl.GetInstanceInfo(ctx); err != nil {
		return nil, fmt.Errorf("microvm %s did not answer Firecracker API: %w. Try: stop or resume the session", id, err)
	}
	return &OpenedSandbox{
		id:          id,
		client:      cl,
		apiSocket:   apiSock,
		vsockSocket: vsockSock,
		configPath:  ConfigPath(id),
	}, nil
}

// Start is not valid on an already-running microvm handle.
func (o *OpenedSandbox) Start(context.Context) (net.Conn, error) {
	return nil, errors.New("microvm sandbox is already running. Try: stop the session before starting it again")
}

// Stop sends SendCtrlAltDel through Firecracker's API socket and waits up to
// grace for the VMM API socket to stop answering.
func (o *OpenedSandbox) Stop(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		grace = defaultStopGrace
	}
	_ = o.client.SendCtrlAltDel(ctx)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !o.running(ctx) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// Kill is a no-op fallback on an opened handle without a parent process PID;
// Firecracker has no immediate-exit HTTP endpoint after start.
func (o *OpenedSandbox) Kill() error { return nil }

// Wait polls until the opened microvm's API socket stops answering.
func (o *OpenedSandbox) Wait() wall.Exit {
	ctx := context.Background()
	for o.running(ctx) {
		time.Sleep(100 * time.Millisecond)
	}
	return wall.Exit{}
}

// Destroy removes the temporary API socket, vsock socket and fc.json while
// leaving the session disk intact for resume or explicit removal.
func (o *OpenedSandbox) Destroy() error {
	var firstErr error
	for _, p := range []string{o.apiSocket, o.vsockSocket, o.configPath} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// Abilities reports optional capabilities of an opened Firecracker handle.
func (o *OpenedSandbox) Abilities() wall.Abilities { return wall.Abilities{} }

func (o *OpenedSandbox) running(ctx context.Context) bool {
	if _, err := os.Stat(o.apiSocket); err != nil {
		return false
	}
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err := o.client.GetInstanceInfo(tctx)
	return err == nil
}

// ConfigPath returns the path to a session's Firecracker config file
// (<SessionDir>/fc.json, spec 21.5).
func ConfigPath(id string) string {
	return filepath.Join(paths.SessionDir(id), "fc.json")
}

// ResolveRuntimeBundle locates the Firecracker binary and guest kernel on this
// host (plus any legacy tools.erofs sidecar when present). It prefers H9's
// content-addressed store under artefacts/sha256/ (via stored runtime label
// manifests) and falls back to the default pinned runtime folder. Callers that
// boot a microvm should use ResolveRuntimeBundleForHelper so the tools image
// matches the running helper.
func ResolveRuntimeBundle(preferredLabel string) (RuntimeBundle, error) {
	if b, ok := resolveStoredRuntimeLabel(preferredLabel); ok {
		return b, nil
	}
	if b, ok := resolveDefaultRuntimeDir(preferredLabel); ok {
		return b, nil
	}
	rp := DefaultRuntimePaths()
	return RuntimeBundle{}, fmt.Errorf(
		"firecracker runtime files (firecracker, vmlinux) are not installed in %s. Try: run %s wall install firecracker",
		rp.Dir, brand.HostBinary,
	)
}

// ResolveRuntimeBundleForHelper locates the Firecracker binary and guest
// kernel on this host and ensures the verified dm-verity tools image matching
// helperBin (keyed by helperBin's SHA-256 and built under a lock when missing).
func ResolveRuntimeBundleForHelper(ctx context.Context, preferredLabel, helperBin string) (RuntimeBundle, error) {
	b, err := ResolveRuntimeBundle(preferredLabel)
	if err != nil {
		return RuntimeBundle{}, err
	}
	rec, err := chv.EnsureToolsImageForHelper(ctx, helperBin, chv.ToolsBuildOptions{
		AllowExt4Fallback: true,
	})
	if err != nil {
		return RuntimeBundle{}, err
	}
	b.Tools = rec.DiskVerity()
	return b, nil
}

func resolveDefaultRuntimeDir(preferredLabel string) (RuntimeBundle, bool) {
	label := preferredLabel
	if label == "" {
		label = RuntimeLabel
	}
	rp := RuntimePathsIn(filepath.Join(paths.RuntimeArtefactsDir(), label))
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			return RuntimeBundle{}, false
		}
	}
	b := RuntimeBundle{
		Label:  label,
		VMM:    rp.VMM,
		Kernel: rp.Kernel,
	}
	if tools, ok := readToolsSidecar(rp.Tools); ok {
		b.Tools = tools
	}
	return b, true
}

func readToolsSidecar(toolsPath string) (chv.DiskVerity, bool) {
	clean := filepath.Clean(toolsPath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return chv.DiskVerity{}, false
	}
	defer func() { _ = root.Close() }()
	base := filepath.Base(clean)
	if fi, err := root.Stat(base); err != nil || fi.IsDir() {
		return chv.DiskVerity{}, false
	}
	b, err := root.ReadFile(base + ".json")
	if err != nil {
		return chv.DiskVerity{}, false
	}
	var rec chv.ToolsRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.RootHash == "" || rec.DataBlocks == 0 {
		return chv.DiskVerity{}, false
	}
	return chv.DiskVerity{
		Path:          clean,
		RootHash:      rec.RootHash,
		DataBlocks:    rec.DataBlocks,
		HasSuperblock: false,
		FSType:        rec.FSType,
	}, true
}

func resolveStoredRuntimeLabel(preferredLabel string) (RuntimeBundle, bool) {
	arch := runtime.GOARCH
	if preferredLabel != "" {
		if rec, ok := readStoredLabelJSON(paths.RuntimeLabelFile(preferredLabel)); ok {
			if bundle, ok := bundleFromStoredLabel(rec, arch); ok {
				return bundle, true
			}
		}
	}
	entries, err := os.ReadDir(paths.ArtefactsRuntimeDir())
	if err != nil {
		return RuntimeBundle{}, false
	}
	type labelCandidate struct {
		rec     api.StoredRuntimeLabel
		modTime time.Time
	}
	var cands []labelCandidate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(paths.ArtefactsRuntimeDir(), e.Name())
		if preferredLabel != "" && p == paths.RuntimeLabelFile(preferredLabel) {
			continue
		}
		rec, ok := readStoredLabelJSON(p)
		if !ok || len(rec.Items) == 0 {
			continue
		}
		var mod time.Time
		if fi, serr := e.Info(); serr == nil {
			mod = fi.ModTime()
		}
		cands = append(cands, labelCandidate{rec: rec, modTime: mod})
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].rec.RecordedAt.Equal(cands[j].rec.RecordedAt) {
			return cands[i].rec.RecordedAt.After(cands[j].rec.RecordedAt)
		}
		if !cands[i].modTime.Equal(cands[j].modTime) {
			return cands[i].modTime.After(cands[j].modTime)
		}
		return cands[i].rec.Runtime > cands[j].rec.Runtime
	})
	for _, c := range cands {
		if bundle, ok := bundleFromStoredLabel(c.rec, arch); ok {
			return bundle, true
		}
	}
	return RuntimeBundle{}, false
}

func readStoredLabelJSON(path string) (api.StoredRuntimeLabel, bool) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return api.StoredRuntimeLabel{}, false
	}
	var rec api.StoredRuntimeLabel
	if json.Unmarshal(b, &rec) != nil {
		return api.StoredRuntimeLabel{}, false
	}
	return rec, true
}

func bundleFromStoredLabel(rec api.StoredRuntimeLabel, arch string) (RuntimeBundle, bool) {
	b := RuntimeBundle{Label: rec.Runtime}
	var toolsPath string
	for _, it := range rec.Items {
		if it.Arch != "" && it.Arch != arch {
			continue
		}
		hexDigest, ok := api.NormalizeSHA256Hex(it.SHA256)
		if !ok {
			continue
		}
		artPath := paths.ArtefactFile(hexDigest)
		if fi, err := os.Stat(artPath); err != nil || fi.IsDir() {
			continue
		}
		switch {
		case strings.HasPrefix(it.Name, DriverName):
			b.VMM = artPath
			b.Files = append(b.Files, hexDigest)
		case it.Kind == "kernel" || strings.HasPrefix(it.Name, "vmlinux") || strings.HasPrefix(it.Name, "Image"):
			b.Kernel = artPath
			b.Files = append(b.Files, hexDigest)
		case it.Kind == "tools" || strings.HasPrefix(it.Name, "tools"):
			toolsPath = artPath
			b.Files = append(b.Files, hexDigest)
		}
	}
	if b.VMM == "" || b.Kernel == "" {
		return RuntimeBundle{}, false
	}
	if toolsPath != "" {
		if tools, ok := readToolsSidecar(toolsPath); ok {
			b.Tools = tools
		}
	}
	return b, true
}
