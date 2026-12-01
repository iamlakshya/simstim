package gvisor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

// Mount describes one host-to-guest bind mount inside the OCI bundle.
type Mount struct {
	Source   string `json:"source"`
	Dest     string `json:"dest"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// Spec describes one gVisor sandbox to prepare and run via upstream runsc.
type Spec struct {
	SessionID      string   `json:"session_id"`
	SessionDir     string   `json:"session_dir"`
	HelperExe      string   `json:"helper_exe"`
	Rootfs         string   `json:"rootfs"`
	WorkspaceHost  string   `json:"workspace_host"`
	WorkspaceGuest string   `json:"workspace_guest"`
	GuestHome      string   `json:"guest_home,omitempty"`
	StateHost      string   `json:"state_host"`
	StateDirs      []string `json:"state_dirs,omitempty"`
	CacheHost      string   `json:"cache_host,omitempty"`
	CacheDirs      []string `json:"cache_dirs,omitempty"`
	KeepHost       string   `json:"keep_host,omitempty"`
	KeepFiles      []string `json:"keep_files,omitempty"`
	SeedStageHost  string   `json:"seed_stage_host,omitempty"`
	ExtraRO        []Mount  `json:"extra_ro,omitempty"`
	ExtraRW        []Mount  `json:"extra_rw,omitempty"`
	GuestPATH      string   `json:"guest_path,omitempty"`
	ExtraEnv       []string `json:"extra_env,omitempty"`
	RunscPath      string   `json:"runsc_path,omitempty"`
	// Command overrides the default [guestHelper, "wall-init"] entrypoint,
	// used by the driver's smoke probe and unit tests.
	Command []string `json:"command,omitempty"`
	// HostUID and HostGID override os.Getuid/os.Getgid in unit tests.
	HostUID int `json:"host_uid,omitempty"`
	HostGID int `json:"host_gid,omitempty"`
}

type bundleFS struct {
	stat    func(string) (fs.FileInfo, error)
	homeDir func() (string, error)
	getuid  func() int
	getgid  func() int
}

var defaultBundleFS = bundleFS{
	stat:    os.Stat,
	homeDir: os.UserHomeDir,
	getuid:  os.Getuid,
	getgid:  os.Getgid,
}

// BundlePlan holds the generated OCI config, synthetic /etc files and host
// state paths for one gVisor sandbox backed by the session's read-only image
// rootfs (decision 0061).
type BundlePlan struct {
	Config       ociSpec
	SyntheticEtc map[string][]byte // filename under bundle/etc/ -> bytes
	StatePaths   []string
	CachePaths   []string
	GuestHelper  string
	GuestRunDir  string
}

// BuildBundlePlan validates spec and computes its OCI config and synthetic
// files for bundleDir without touching the filesystem.
func BuildBundlePlan(bundleDir string, spec Spec) (*BundlePlan, error) {
	return buildBundlePlanWithFS(bundleDir, spec, defaultBundleFS)
}

func buildBundlePlanWithFS(bundleDir string, spec Spec, fsOps bundleFS) (*BundlePlan, error) {
	if err := validateSpec(spec, fsOps); err != nil {
		return nil, err
	}
	guestRun := guestenv.GuestRunDir()
	guestHelper := ""
	if spec.HelperExe != "" {
		guestHelper = guestenv.GuestHelperDir() + "/" + filepath.Base(spec.HelperExe)
	}

	args := spec.Command
	if len(args) == 0 {
		args = []string{guestHelper, "wall-init"}
	}

	hostUID := spec.HostUID
	if hostUID == 0 && fsOps.getuid != nil {
		hostUID = fsOps.getuid()
	}
	hostGID := spec.HostGID
	if hostGID == 0 && fsOps.getgid != nil {
		hostGID = fsOps.getgid()
	}

	guestHome := spec.GuestHome
	if guestHome == "" {
		guestHome = guestenv.GuestHome
	}
	synthEtc := syntheticEtcMap(guestHome)
	etcDir := filepath.Join(bundleDir, "etc")
	mounts := buildSystemAndEtcMounts(etcDir)
	mounts = appendHelperAndExtraROMounts(mounts, spec, guestHelper, fsOps)
	mounts, statePaths, cachePaths := appendWritableMounts(mounts, spec, guestRun, guestHome)

	cfg := ociSpec{
		OCIVersion: "1.0.2",
		Process: ociProcess{
			Terminal: false,
			User:     ociUser{UID: guestenv.GuestUID, GID: guestenv.GuestGID},
			Args:     slices.Clone(args),
			Env:      buildEnv(spec, guestRun, guestHome),
			Cwd:      spec.WorkspaceGuest,
			Capabilities: &ociCapabilities{
				Bounding:    []string{},
				Effective:   []string{},
				Inheritable: []string{},
				Permitted:   []string{},
				Ambient:     []string{},
			},
			NoNewPrivileges: true,
		},
		Root:     ociRoot{Path: filepath.Clean(spec.Rootfs), ReadOnly: true},
		Hostname: brand.Name,
		Mounts:   mounts,
		Linux: ociLinux{
			UIDMappings: []ociIDMapping{{
				ContainerID: guestenv.GuestUID,
				HostID:      uint32(max(hostUID, 0)), //nolint:gosec // G115: non-negative uid clamped via max
				Size:        1,
			}},
			GIDMappings: []ociIDMapping{{
				ContainerID: guestenv.GuestGID,
				HostID:      uint32(max(hostGID, 0)), //nolint:gosec // G115: non-negative gid clamped via max
				Size:        1,
			}},
			Namespaces: []ociNamespace{
				{Type: "user"},
				{Type: "pid"},
				{Type: "ipc"},
				{Type: "uts"},
				{Type: "mount"},
			},
			Seccomp: buildOCISeccomp(),
			MaskedPaths: []string{
				"/proc/kcore",
				"/proc/keys",
				"/proc/timer_list",
				"/proc/sched_debug",
				"/sys/firmware",
			},
			ReadonlyPaths: []string{
				"/proc/asound",
				"/proc/bus",
				"/proc/fs",
				"/proc/irq",
				"/proc/sys",
				"/proc/sysrq-trigger",
			},
		},
	}

	return &BundlePlan{
		Config:       cfg,
		SyntheticEtc: synthEtc,
		StatePaths:   statePaths,
		CachePaths:   cachePaths,
		GuestHelper:  guestHelper,
		GuestRunDir:  guestRun,
	}, nil
}

// PrepareBundle stages bundleDir/etc and bundleDir/config.json in a temporary
// directory and publishes bundleDir atomically so retries over read-only 0444
// synthetic /etc files succeed and partial failures leave no broken bundle.
func PrepareBundle(bundleDir string, spec Spec) (*BundlePlan, error) {
	plan, err := BuildBundlePlan(bundleDir, spec)
	if err != nil {
		return nil, err
	}
	for _, dir := range plan.StatePaths {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("prepare session state folder %s: %w", dir, err)
		}
	}
	for _, dir := range plan.CachePaths {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("prepare session cache folder %s: %w", dir, err)
		}
	}

	cleanBundle := filepath.Clean(bundleDir)
	parent := filepath.Dir(cleanBundle)
	if err := paths.EnsurePrivateDir(parent); err != nil {
		return nil, err
	}
	stageDir, err := os.MkdirTemp(parent, ".bundle-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create bundle staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	stageEtc := filepath.Join(stageDir, "etc")
	if err := paths.EnsurePrivateDir(stageEtc); err != nil {
		return nil, err
	}
	etcRoot, err := os.OpenRoot(stageEtc)
	if err != nil {
		return nil, fmt.Errorf("open bundle etc dir: %w", err)
	}
	defer etcRoot.Close()
	for name, data := range plan.SyntheticEtc {
		if err := etcRoot.WriteFile(name, data, 0o444); err != nil {
			return nil, fmt.Errorf("write synthetic /etc/%s: %w", name, err)
		}
	}

	if err := procrun.WriteJSONAtomic(stageDir, "config.json", plan.Config, 0o600); err != nil {
		return nil, fmt.Errorf("write OCI config.json: %w", err)
	}
	if err := procrun.PublishDirAtomic(stageDir, cleanBundle); err != nil {
		return nil, fmt.Errorf("publish OCI bundle: %w", err)
	}
	return plan, nil
}

func validateSpec(spec Spec, fsOps bundleFS) error {
	if strings.TrimSpace(spec.SessionID) == "" {
		return errors.New("gvisor wall: missing session ID. Try: start sessions through the host helper")
	}
	if len(spec.Command) == 0 && !filepath.IsAbs(spec.HelperExe) {
		return errors.New("gvisor wall: helper executable must be an absolute path. Try: check the host helper installation")
	}
	var hostHome string
	if fsOps.homeDir != nil {
		hostHome, _ = fsOps.homeDir()
	}
	if err := guestenv.ValidateRootfs("gvisor wall", spec.Rootfs, hostHome, fsOps.stat); err != nil {
		return err
	}
	if !filepath.IsAbs(spec.WorkspaceHost) {
		return errors.New("gvisor wall: host workspace must be an absolute path. Try: pass --dir with a full path")
	}
	cleanHost := filepath.Clean(spec.WorkspaceHost)
	if cleanHost == "/" {
		return errors.New("gvisor wall: refusing to mount / as the workspace. Try: choose a project directory with --dir")
	}
	if hostHome != "" && cleanHost == filepath.Clean(hostHome) {
		return errors.New("gvisor wall: refusing to mount the host home folder as the workspace. Try: choose a project directory with --dir")
	}
	guestHome, err := api.CheckGuestHomePath(spec.GuestHome)
	if err != nil {
		return fmt.Errorf("gvisor wall: %w", err)
	}
	if _, err := api.CheckGuestWorkspacePath(spec.WorkspaceGuest, guestHome); err != nil {
		return fmt.Errorf("gvisor wall: %w", err)
	}
	for _, rel := range spec.StateDirs {
		if err := validateStateDir(rel); err != nil {
			return err
		}
	}
	if len(spec.StateDirs) > 0 && !filepath.IsAbs(spec.StateHost) {
		return errors.New("gvisor wall: state folder must be an absolute path when state dirs are set. Try: check session state paths")
	}
	for _, rel := range spec.CacheDirs {
		if _, err := sandbox.ValidateCachePath(rel); err != nil {
			return fmt.Errorf("gvisor wall: %w", err)
		}
	}
	if len(spec.CacheDirs) > 0 && !filepath.IsAbs(spec.CacheHost) {
		return errors.New("gvisor wall: cache folder must be an absolute path when cache dirs are set. Try: check session cache paths")
	}
	if err := validateKeepSpec(spec, hostHome); err != nil {
		return err
	}
	if err := guestenv.ValidateSeedStageHost("gvisor wall", spec.SeedStageHost, hostHome); err != nil {
		return err
	}
	for _, m := range append(slices.Clone(spec.ExtraRO), spec.ExtraRW...) {
		if !filepath.IsAbs(m.Source) || !filepath.IsAbs(m.Dest) {
			return fmt.Errorf("gvisor wall: mount %q -> %q must use absolute paths. Try: use full paths", m.Source, m.Dest)
		}
		if guestenv.IsForbiddenHostSource(m.Source, hostHome) {
			return fmt.Errorf("gvisor wall: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", m.Source)
		}
	}
	return nil
}

func validateStateDir(rel string) error {
	return guestenv.ValidateStateDir("gvisor wall", rel)
}

func syntheticEtcMap(guestHome string) map[string][]byte {
	files := guestenv.SyntheticEtcFiles(guestHome, false)
	out := make(map[string][]byte, len(files))
	for _, f := range files {
		out[f.Name] = f.Data
	}
	return out
}

func buildSystemAndEtcMounts(etcDir string) []ociMount {
	mounts := make([]ociMount, 0, 9)
	mounts = append(mounts,
		ociMount{Destination: "/proc", Type: "proc", Source: "proc"},
		ociMount{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		ociMount{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		ociMount{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		ociMount{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
	)
	for _, name := range []string{"passwd", "group", "hosts", "resolv.conf"} {
		mounts = append(mounts, ociMount{
			Destination: "/etc/" + name,
			Type:        "bind",
			Source:      filepath.Join(etcDir, name),
			Options:     []string{"rbind", "ro"},
		})
	}
	return mounts
}

func appendHelperAndExtraROMounts(mounts []ociMount, spec Spec, guestHelper string, fsOps bundleFS) []ociMount {
	if spec.HelperExe != "" && guestHelper != "" {
		mounts = append(mounts, ociMount{
			Destination: guestHelper,
			Type:        "bind",
			Source:      spec.HelperExe,
			Options:     []string{"rbind", "ro"},
		})
		vtHost := filepath.Join(filepath.Dir(spec.HelperExe), brand.VTBinary)
		if fi, err := fsOps.stat(vtHost); err == nil && !fi.IsDir() {
			mounts = append(mounts, ociMount{
				Destination: guestenv.GuestHelperDir() + "/" + brand.VTBinary,
				Type:        "bind",
				Source:      vtHost,
				Options:     []string{"rbind", "ro"},
			})
		}
	}
	for _, m := range spec.ExtraRO {
		mounts = append(mounts, ociMount{
			Destination: m.Dest,
			Type:        "bind",
			Source:      m.Source,
			Options:     []string{"rbind", "ro"},
		})
	}
	return mounts
}

func appendWritableMounts(mounts []ociMount, spec Spec, guestRun, guestHome string) (outMounts []ociMount, statePaths, cachePaths []string) {
	uidOpt := "uid=" + strconv.Itoa(guestenv.GuestUID)
	gidOpt := "gid=" + strconv.Itoa(guestenv.GuestGID)
	mounts = append(mounts,
		ociMount{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
		ociMount{Destination: "/var/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
		ociMount{Destination: "/run", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=0700", uidOpt, gidOpt}},
		ociMount{Destination: guestRun, Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=0700", uidOpt, gidOpt}},
		ociMount{Destination: guestHome, Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=0700", uidOpt, gidOpt}},
	)
	mounts = appendSeedStageMount(mounts, spec.SeedStageHost, guestRun)

	planned, statePaths, cachePaths := guestenv.PlanHomeSubMounts(spec.StateHost, spec.StateDirs, spec.CacheHost, spec.CacheDirs, guestHome)
	mounts, statePaths = appendKeepMount(mounts, statePaths, spec, guestRun)
	subMounts := make([]ociMount, 0, len(planned))
	homeBindDests := make([]string, 0, len(planned)+1+len(spec.ExtraRW))
	for _, hm := range planned {
		homeBindDests = append(homeBindDests, hm.GuestPath)
		subMounts = append(subMounts, ociMount{
			Destination: hm.GuestPath,
			Type:        "bind",
			Source:      hm.HostPath,
			Options:     []string{"rbind", "rw"},
		})
	}
	homeBindDests = append(homeBindDests, spec.WorkspaceGuest)
	for _, m := range spec.ExtraRW {
		homeBindDests = append(homeBindDests, m.Dest)
	}
	mounts = appendHomeParentTmpfs(mounts, guestHome, homeBindDests, uidOpt, gidOpt)
	mounts = append(mounts, subMounts...)
	mounts = append(mounts, ociMount{
		Destination: spec.WorkspaceGuest,
		Type:        "bind",
		Source:      spec.WorkspaceHost,
		Options:     []string{"rbind", "rw"},
	})
	for _, m := range spec.ExtraRW {
		mounts = append(mounts, ociMount{
			Destination: m.Dest,
			Type:        "bind",
			Source:      m.Source,
			Options:     []string{"rbind", "rw"},
		})
	}
	return mounts, statePaths, cachePaths
}

func buildEnv(spec Spec, guestRun, guestHome string) []string {
	guestPATH := spec.GuestPATH
	if guestPATH == "" {
		guestPATH = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{
		"HOME=" + guestHome,
		"USER=agent",
		"LOGNAME=agent",
		"LANG=C.UTF-8",
		"PATH=" + guestPATH,
		brand.Env("GUEST_RUN_DIR") + "=" + guestRun,
	}
	for _, kv := range spec.ExtraEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
			env = append(env, kv)
		}
	}
	return env
}
