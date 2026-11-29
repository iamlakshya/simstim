package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// Guest paths inside every process-wall sandbox (isolation spec 7.1).
const (
	GuestHome     = "/home/agent"
	GuestUID      = 1000
	GuestGID      = 1000
	GuestProxyURL = "http://127.0.0.1:3128"
)

// GuestHelperDir is the read-only folder holding the host helper and shadow
// terminal inside a process-wall sandbox.
func GuestHelperDir() string { return "/opt/" + brand.Name + "/bin" }

// GuestRunDir is the private runtime folder inside a process-wall sandbox.
func GuestRunDir() string { return "/run/" + brand.Name }

// Mount describes one bind mount into the sandbox.
type Mount struct {
	Source   string `json:"source"`
	Dest     string `json:"dest"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// BindData is a small synthetic file mounted read-only into the sandbox via
// bubblewrap's --ro-bind-data flag.
type BindData struct {
	Name string
	Dest string
	Data []byte
}

// Spec describes one process-wall sandbox to launch via bubblewrap.
type Spec struct {
	SessionID      string
	HelperExe      string
	Rootfs         string
	WorkspaceHost  string
	WorkspaceGuest string
	GuestHome      string
	StateHost      string
	StateDirs      []string
	CacheHost      string
	CacheDirs      []string
	KeepHost       string
	KeepFiles      []string
	SeedStageHost  string
	ExtraRO        []Mount
	ExtraRW        []Mount
	GuestPATH      string
	ExtraEnv       []string
	ShareNet       bool
	BwrapPath      string
	// DisableUserNS passes --disable-userns to bwrap when true (supported since
	// bubblewrap 0.8.0). Seccomp also blocks nested user namespaces regardless.
	DisableUserNS bool
}

// Plan is the validated bubblewrap command and confinement plan built from Spec.
type Plan struct {
	BwrapPath   string
	Args        []string
	BindData    []BindData
	Landlock    LandlockConfig
	GuestRunDir string
	GuestHelper string
	StatePaths  []string
	CachePaths  []string
}

// refusedStateFiles lists shell startup or hook files that must never be
// persisted across sandbox starts (isolation spec 6.11 and 7.1).
var refusedStateFiles = map[string]bool{
	".bashrc":               true,
	".profile":              true,
	".bash_profile":         true,
	".bash_login":           true,
	".zshrc":                true,
	".zprofile":             true,
	".zshenv":               true,
	".claude/settings.json": true,
}

type planFS struct {
	lstat    func(string) (fs.FileInfo, error)
	stat     func(string) (fs.FileInfo, error)
	readlink func(string) (string, error)
	readDir  func(string) ([]os.DirEntry, error)
	lookPath func(string) (string, error)
	homeDir  func() (string, error)
}

var defaultPlanFS = planFS{
	lstat:    os.Lstat,
	stat:     os.Stat,
	readlink: os.Readlink,
	readDir:  os.ReadDir,
	lookPath: exec.LookPath,
	homeDir:  os.UserHomeDir,
}

// BuildPlan validates spec and builds the bubblewrap argument list, synthetic
// /etc files and Landlock path rules for a process-wall sandbox backed by the
// session's read-only unpacked image rootfs (decision 0061).
//
// File descriptor slots reserved by Start():
//   - fd 3: inherited internal/link socketpair (ExtraFiles[0])
//   - fd 4: compiled seccomp-bpf program (--seccomp 4)
//   - fd 5+i: synthetic /etc files (--ro-bind-data <5+i> <dest>)
func BuildPlan(spec Spec) (*Plan, error) {
	return buildPlanWithFS(spec, defaultPlanFS)
}

const (
	seccompFD      = 4
	firstBindDataF = 5
)

func buildPlanWithFS(spec Spec, fsOps planFS) (*Plan, error) {
	if err := validateSpec(spec, fsOps); err != nil {
		return nil, err
	}
	bwrapPath := spec.BwrapPath
	if bwrapPath == "" {
		p, err := fsOps.lookPath("bwrap")
		if err != nil {
			return nil, errors.New("bubblewrap (bwrap) is not installed. Try: install the bubblewrap package on the host (for example: sudo apt install bubblewrap)")
		}
		bwrapPath = p
	}

	guestRun := GuestRunDir()
	guestHome := spec.guestHome()
	helperDir := filepath.Dir(spec.HelperExe)
	guestHelper := GuestHelperDir() + "/" + filepath.Base(spec.HelperExe)

	llCfg := buildLandlockConfig(spec, guestRun, guestHome, fsOps)
	llJSON, err := EncodeLandlockEnv(llCfg)
	if err != nil {
		return nil, err
	}

	writableRoot := needsWritableRoot(spec, guestHome, fsOps)
	bindData := syntheticEtcFiles(spec.ShareNet, guestHome)
	args := namespaceArgs(spec)
	args, err = appendRootfsMounts(args, spec.Rootfs, bindData, writableRoot, fsOps)
	if err != nil {
		return nil, err
	}
	args = appendHelperAndExtraROMounts(args, spec, helperDir, guestHelper, fsOps)

	args, statePaths, cachePaths := appendWritableMounts(args, spec, guestRun, guestHome, writableRoot, fsOps)
	args = appendEnvArgs(args, spec, guestRun, guestHome, llJSON)
	args = append(args, "--seccomp", strconv.Itoa(seccompFD))
	args = append(args, "--", guestHelper, "wall-init")

	return &Plan{
		BwrapPath:   bwrapPath,
		Args:        args,
		BindData:    bindData,
		Landlock:    llCfg,
		GuestRunDir: guestRun,
		GuestHelper: guestHelper,
		StatePaths:  statePaths,
		CachePaths:  cachePaths,
	}, nil
}

func validateSpec(spec Spec, fsOps planFS) error {
	if strings.TrimSpace(spec.SessionID) == "" {
		return errors.New("process wall: missing session ID. Try: start sessions through the host helper")
	}
	if !filepath.IsAbs(spec.HelperExe) {
		return errors.New("process wall: helper executable must be an absolute path. Try: check the host helper installation")
	}
	hostHome, _ := fsOps.homeDir()
	if err := validateRootfs(spec.Rootfs, hostHome, fsOps); err != nil {
		return err
	}
	if !filepath.IsAbs(spec.WorkspaceHost) {
		return errors.New("process wall: host workspace must be an absolute path. Try: pass --dir with a full path")
	}
	cleanHost := filepath.Clean(spec.WorkspaceHost)
	if cleanHost == "/" {
		return errors.New("process wall: refusing to mount / as the workspace. Try: choose a project directory with --dir")
	}
	if hostHome != "" && cleanHost == filepath.Clean(hostHome) {
		return errors.New("process wall: refusing to mount the host home folder as the workspace. Try: choose a project directory with --dir")
	}
	if err := validateGuestPaths(spec); err != nil {
		return err
	}
	for _, rel := range spec.StateDirs {
		if err := validateStateDir(rel); err != nil {
			return err
		}
	}
	if len(spec.StateDirs) > 0 && !filepath.IsAbs(spec.StateHost) {
		return errors.New("process wall: state folder must be an absolute path when state dirs are set. Try: check session state paths")
	}
	for _, rel := range spec.CacheDirs {
		if _, err := sandbox.ValidateCachePath(rel); err != nil {
			return fmt.Errorf("process wall: %w", err)
		}
	}
	if len(spec.CacheDirs) > 0 && !filepath.IsAbs(spec.CacheHost) {
		return errors.New("process wall: cache folder must be an absolute path when cache dirs are set. Try: check session cache paths")
	}
	for _, rel := range spec.KeepFiles {
		if _, err := api.CheckKeepPath(rel); err != nil {
			return fmt.Errorf("process wall: %s (%w). Try: remove startup files from sandbox.keep", api.KeepRefusedCode, err)
		}
	}
	if len(spec.KeepFiles) > 0 && !filepath.IsAbs(spec.KeepHost) {
		return errors.New("process wall: keep folder must be an absolute path when keep files are set. Try: check session state paths")
	}
	if err := validateSeedStageHost(spec.SeedStageHost, hostHome); err != nil {
		return err
	}
	for _, m := range append(slices.Clone(spec.ExtraRO), spec.ExtraRW...) {
		if !filepath.IsAbs(m.Source) || !filepath.IsAbs(m.Dest) {
			return fmt.Errorf("process wall: mount %q -> %q must use absolute paths. Try: use full paths", m.Source, m.Dest)
		}
		if isForbiddenHostSource(m.Source, hostHome) {
			return fmt.Errorf("process wall: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", m.Source)
		}
	}
	return nil
}

func validateSeedStageHost(seedStageHost, hostHome string) error {
	if seedStageHost == "" {
		return nil
	}
	if !filepath.IsAbs(seedStageHost) {
		return errors.New("process wall: seed stage folder must be an absolute path. Try: check session state paths")
	}
	if isForbiddenHostSource(seedStageHost, hostHome) {
		return fmt.Errorf("process wall: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", seedStageHost)
	}
	return nil
}

func validateRootfs(rootfs, hostHome string, fsOps planFS) error {
	if strings.TrimSpace(rootfs) == "" {
		return errors.New("process wall: missing session image root file system. Try: run " + brand.Name + " image pull default <host>")
	}
	if !filepath.IsAbs(rootfs) {
		return fmt.Errorf("process wall: session image root file system %q must be an absolute path. Try: re-pull the session image", rootfs)
	}
	clean := filepath.Clean(rootfs)
	if isForbiddenHostSource(clean, hostHome) {
		return fmt.Errorf("process wall: refusing to use host directory %q as the session root file system. Try: pull a session image first", rootfs)
	}
	fi, err := fsOps.stat(clean)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("process wall: session image root file system %q is missing. Try: run "+brand.Name+" image pull default <host>", rootfs)
	}
	return nil
}

func isForbiddenHostSource(src, hostHome string) bool {
	c := filepath.Clean(src)
	switch c {
	case "/", "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64":
		return true
	}
	return hostHome != "" && c == filepath.Clean(hostHome)
}

func validateStateDir(rel string) error {
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("process wall: invalid state dir %q. Try: use a relative path under the guest home", rel)
	}
	if refusedStateFiles[clean] {
		return fmt.Errorf("process wall: refusing to persist startup file %q across starts. Try: keep data folders only", rel)
	}
	return nil
}

func namespaceArgs(spec Spec) []string {
	args := []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
		"--unshare-cgroup-try",
	}
	if !spec.ShareNet {
		args = append(args, "--unshare-net")
	}
	args = append(args,
		"--uid", strconv.Itoa(GuestUID),
		"--gid", strconv.Itoa(GuestGID),
		"--hostname", brand.Name,
		"--cap-drop", "ALL",
		"--die-with-parent",
		"--new-session",
	)
	if spec.DisableUserNS {
		args = append(args, "--disable-userns")
	}
	return args
}

func appendRootfsMounts(args []string, rootfs string, bindData []BindData, writableRoot bool, fsOps planFS) ([]string, error) {
	clean := filepath.Clean(rootfs)
	if !writableRoot {
		args = append(args,
			"--ro-bind", clean, "/",
			"--proc", "/proc",
			"--dev", "/dev",
		)
	} else {
		var entries []os.DirEntry
		if fsOps.readDir != nil {
			var err error
			entries, err = fsOps.readDir(clean)
			if err != nil {
				return nil, fmt.Errorf("process wall: list session root file system %s: %w. Try: re-pull the session image", clean, err)
			}
		}
		for _, e := range entries {
			name := e.Name()
			switch name {
			case "proc", "dev", "tmp", "run":
				continue
			}
			src := filepath.Join(clean, name)
			dst := "/" + name
			if e.Type()&os.ModeSymlink != 0 {
				target, err := fsOps.readlink(src)
				if err != nil {
					return nil, fmt.Errorf("process wall: read symlink %s: %w. Try: re-pull the session image", src, err)
				}
				args = append(args, "--symlink", target, dst)
				continue
			}
			args = append(args, "--ro-bind", src, dst)
		}
		args = append(args, "--proc", "/proc", "--dev", "/dev")
	}
	for i, bd := range bindData {
		args = append(args, "--perms", "0444", "--ro-bind-data", strconv.Itoa(firstBindDataF+i), bd.Dest)
	}
	return args, nil
}

func appendHelperAndExtraROMounts(args []string, spec Spec, helperDir, guestHelper string, fsOps planFS) []string {
	optBrand := "/opt/" + brand.Name
	var agentRO, otherOptRO, otherRO []Mount
	for _, m := range spec.ExtraRO {
		switch {
		case m.Dest == "/opt/agents" || strings.HasPrefix(m.Dest, "/opt/agents/"):
			agentRO = append(agentRO, m)
		case strings.HasPrefix(m.Dest, "/opt/"):
			otherOptRO = append(otherOptRO, m)
		default:
			otherRO = append(otherRO, m)
		}
	}

	// Only overlay /opt with a remounted-RO tmpfs when a caller mounts an
	// ExtraRO path under /opt outside /opt/<brand> and /opt/agents; otherwise
	// keep /opt from the session image visible and mount /opt/<brand> and
	// /opt/agents independently.
	if len(otherOptRO) > 0 {
		args = append(args, "--perms", "0755", "--tmpfs", "/opt")
		args = appendHelperBinds(args, spec.HelperExe, helperDir, guestHelper, fsOps)
		for _, m := range agentRO {
			args = append(args, "--ro-bind", m.Source, m.Dest)
		}
		for _, m := range otherOptRO {
			args = append(args, "--ro-bind", m.Source, m.Dest)
		}
		args = append(args, "--remount-ro", "/opt")
	} else {
		args = append(args, "--perms", "0755", "--tmpfs", optBrand)
		args = appendHelperBinds(args, spec.HelperExe, helperDir, guestHelper, fsOps)
		args = append(args, "--remount-ro", optBrand)
		if len(agentRO) == 1 && agentRO[0].Dest == "/opt/agents" {
			args = append(args, "--ro-bind", agentRO[0].Source, "/opt/agents")
		} else if len(agentRO) > 0 {
			args = append(args, "--perms", "0755", "--tmpfs", "/opt/agents")
			for _, m := range agentRO {
				args = append(args, "--ro-bind", m.Source, m.Dest)
			}
			args = append(args, "--remount-ro", "/opt/agents")
		}
	}
	for _, m := range otherRO {
		args = append(args, "--ro-bind", m.Source, m.Dest)
	}
	return args
}

func appendHelperBinds(args []string, helperExe, helperDir, guestHelper string, fsOps planFS) []string {
	args = append(args,
		"--perms", "0755", "--dir", GuestHelperDir(),
		"--ro-bind", helperExe, guestHelper,
	)
	vtHost := filepath.Join(helperDir, brand.VTBinary)
	if fi, serr := fsOps.stat(vtHost); serr == nil && !fi.IsDir() {
		args = append(args, "--ro-bind", vtHost, GuestHelperDir()+"/"+brand.VTBinary)
	}
	return args
}
