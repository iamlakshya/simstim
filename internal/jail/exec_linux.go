//go:build linux

package jail

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/landlock-lsm/go-landlock/landlock"
	"golang.org/x/sys/unix"
)

type execConfig struct {
	TargetPath         string     `json:"target_path"`
	CloseTargetFD      bool       `json:"close_target_fd,omitempty"`
	Argv               []string   `json:"argv"`
	Env                []string   `json:"env"`
	Net                NetMode    `json:"net"`
	Binds              []Bind     `json:"binds,omitempty"`
	Rules              []PathRule `json:"rules,omitempty"`
	Profile            Profile    `json:"profile,omitempty"`
	InMountNS          bool       `json:"in_mount_ns,omitempty"`
	SkipLandlock       bool       `json:"skip_landlock,omitempty"`
	SkipSeccomp        bool       `json:"skip_seccomp,omitempty"`
	InheritedFileCount int        `json:"inherited_file_count,omitempty"`
	StageMemfdExec     bool       `json:"stage_memfd_exec,omitempty"`
	TargetSHA256       string     `json:"target_sha256,omitempty"`
	TargetSize         int64      `json:"target_size,omitempty"`
	StageDirs          []string   `json:"stage_dirs,omitempty"`
}

// LandlockABI returns the running kernel's Landlock ABI version, or 0 when
// Landlock is disabled or unsupported (for example on Linux < 5.13).
func LandlockABI() int {
	return landlockKernelABI()
}

// landlockKernelABI returns the running kernel's Landlock ABI version, or 0
// when Landlock is disabled or unsupported.
func landlockKernelABI() int {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// RunExec implements the internal `jail-exec --config-fd <fd>` trampoline. It
// immediately locks itself to one OS thread, clears dumpability and core dumps
// (so same-UID processes cannot reach its /proc/<pid>/fd), verifies and reads
// its sealed memfd confinement plan, optionally stages a sealed memfd binary
// into a non-dumpable O_TMPFILE|O_EXCL copy, enforces Landlock and seccomp,
// re-verifies any staged copy right before exec, and replaces itself with the
// target binary via execve. It never calls setgroups.
func RunExec(args []string) error {
	if len(args) != 2 || args[0] != "--config-fd" {
		return errors.New("jail-exec: expected --config-fd <fd>. Try: invoke commands through internal/jail.Command")
	}
	fdNum, err := strconv.Atoi(args[1])
	if err != nil || fdNum < 3 {
		return fmt.Errorf("jail-exec: invalid config fd %q. Try: invoke commands through internal/jail.Command", args[1])
	}

	// Keep all confinement syscalls, staging and unix.Exec on the same OS
	// thread, and become non-dumpable BEFORE reading config or staging any
	// O_TMPFILE so same-UID processes cannot reach /proc/<pid>/fd.
	runtime.LockOSThread()

	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("jail-exec: disable core dumps: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("jail-exec: clear dumpable flag: %w", err)
	}
	dumpable, derr := processDumpable()
	if derr != nil {
		return fmt.Errorf("jail-exec: verify PR_GET_DUMPABLE==0: %w. Try: check kernel prctl restrictions", derr)
	}
	if dumpable != 0 {
		return fmt.Errorf("jail-exec: PR_GET_DUMPABLE remained %d after PR_SET_DUMPABLE=0. Try: check kernel prctl restrictions", dumpable)
	}

	cfg, err := readSealedExecConfig(fdNum)
	if err != nil {
		return err
	}

	execTargetPath := cfg.TargetPath
	var stagedFile *os.File
	var wantSHA256 []byte
	if cfg.StageMemfdExec {
		stagedFile, wantSHA256, err = stageExecTargetInNonDumpableProcess(cfg)
		if err != nil {
			return err
		}
		defer func() { _ = stagedFile.Close() }()
		execTargetPath = "/proc/self/fd/" + strconv.Itoa(int(stagedFile.Fd()))
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("jail-exec: set PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if err := dropCapabilities(); err != nil {
		return err
	}

	if !cfg.SkipLandlock {
		llCfg := cfg
		llCfg.TargetPath = execTargetPath
		if err := applyJailLandlock(llCfg); err != nil {
			return err
		}
	}

	if cfg.CloseTargetFD {
		if targetFD, ok := parseProcFDNumber(cfg.TargetPath); ok {
			unix.CloseOnExec(targetFD)
		}
	}

	if !cfg.SkipSeccomp {
		rawBPF, err := SeccompInstructions(cfg.Profile, cfg.Net)
		if err != nil {
			return err
		}
		if err := installSeccompBPF(rawBPF); err != nil {
			return err
		}
	}

	if stagedFile != nil {
		if err := reverifyStagedExecFD(stagedFile, cfg.TargetSize, wantSHA256); err != nil {
			return fmt.Errorf("jail-exec: pre-exec verify: %w", err)
		}
	}

	err = unix.Exec(execTargetPath, cfg.Argv, cfg.Env)
	runtime.KeepAlive(stagedFile)
	if err != nil {
		return fmt.Errorf("jail-exec: exec %s: %w", execTargetPath, err)
	}
	return nil
}

func readSealedExecConfig(fdNum int) (execConfig, error) {
	cfgFile := os.NewFile(uintptr(fdNum), "jail-config")
	if cfgFile == nil {
		return execConfig{}, errors.New("jail-exec: config fd is not open. Try: invoke commands through internal/jail.Command")
	}
	defer func() { _ = cfgFile.Close() }()
	if err := verifySealedMemfd(cfgFile); err != nil {
		return execConfig{}, fmt.Errorf("jail-exec: reject unsealed config fd: %w", err)
	}
	rawCfg, readErr := io.ReadAll(io.LimitReader(cfgFile, 1<<20))
	if readErr != nil {
		return execConfig{}, fmt.Errorf("jail-exec: read config: %w", readErr)
	}
	var cfg execConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return execConfig{}, fmt.Errorf("jail-exec: decode config: %w", err)
	}
	if cfg.TargetPath == "" || len(cfg.Argv) == 0 {
		return execConfig{}, errors.New("jail-exec: missing target command in config")
	}
	return cfg, nil
}

func stageExecTargetInNonDumpableProcess(cfg execConfig) (*os.File, []byte, error) {
	srcFDNum, ok := parseProcFDNumber(cfg.TargetPath)
	if !ok {
		return nil, nil, fmt.Errorf("jail-exec: staged target %q is not a /proc/self/fd descriptor", cfg.TargetPath)
	}
	wantSHA256, err := hex.DecodeString(cfg.TargetSHA256)
	if err != nil || len(wantSHA256) != 32 {
		return nil, nil, errors.New("jail-exec: invalid staged target SHA-256 in config")
	}
	if cfg.TargetSize <= 0 || cfg.TargetSize > maxStagedExecBytes {
		return nil, nil, fmt.Errorf("jail-exec: invalid staged target size %d", cfg.TargetSize)
	}
	dirs := cfg.StageDirs
	if len(dirs) == 0 {
		if cfg.InMountNS {
			dirs = []string{"/tmp"}
		} else {
			dirs = defaultExecTempDirs()
		}
	}
	dupFD, err := unix.FcntlInt(uintptr(srcFDNum), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, nil, fmt.Errorf("jail-exec: dup target fd %d: %w", srcFDNum, err)
	}
	srcDup := os.NewFile(uintptr(dupFD), "jail-target-memfd")
	defer func() { _ = srcDup.Close() }()

	rf, err := stageUnlinkedExecFromFD(srcDup, dirs, cfg.TargetSize, wantSHA256, defaultStageExecOps())
	if err != nil {
		return nil, nil, err
	}
	return rf, wantSHA256, nil
}

func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil &&
		!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return fmt.Errorf("jail-exec: clear ambient capabilities: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("jail-exec: drop capabilities: %w", err)
	}
	return nil
}

func applyJailLandlock(cfg execConfig) error {
	abi := landlockKernelABI()
	if !cfg.InMountNS {
		if err := checkNoUserNSLandlockABI(abi); err != nil {
			return err
		}
	} else if abi < 1 {
		return errors.New("jail-exec: Landlock is not enabled on this kernel. Try: boot Linux 5.13 or later with Landlock enabled")
	}

	var rules []landlock.Rule
	// Read-only system runtime libraries and binaries.
	rules = append(rules, landlock.RODirs("/usr", "/bin", "/sbin", "/lib", "/lib64").IgnoreIfMissing())

	// Minimal /etc entries for dynamic linking (and DNS/TLS for NetHost).
	etcPaths := baseEtcPaths
	if cfg.Net == NetHost {
		etcPaths = slices.Concat(baseEtcPaths, netHostEtcPaths)
	}
	rules = append(rules, pathRulesForList(etcPaths, false, false, abi)...)

	// The target binary itself (and its resolved symlink target if any).
	// Skip non-regular or MNT_INTERNAL /proc/self/fd/N descriptors (such as
	// memfds, pipes or sockets) because Linux rejects landlock_add_rule on
	// them with EBADFD while still allowing execve and direct fd reads.
	if !isProcFDPath(cfg.TargetPath) {
		rules = append(rules, landlock.ROFiles(cfg.TargetPath).IgnoreIfMissing())
		if realTarget, err := filepath.EvalSymlinks(cfg.TargetPath); err == nil && realTarget != "" && realTarget != cfg.TargetPath {
			rules = append(rules, landlock.ROFiles(realTarget).IgnoreIfMissing())
		}
	} else if isLandlockableProcFD(cfg.TargetPath) {
		rules = append(rules, landlock.ROFiles(cfg.TargetPath).IgnoreIfMissing())
	}

	// Allow reading inherited regular-file descriptors via /proc/self/fd/N
	// (such as verified fs-verity binaries, kernels and read-only disk images),
	// skipping pipes, sockets and MNT_INTERNAL memfds.
	for i := range cfg.InheritedFileCount {
		fdPath := "/proc/self/fd/" + strconv.Itoa(3+i)
		if isLandlockableProcFD(fdPath) {
			rules = append(rules, landlock.ROFiles(fdPath).IgnoreIfMissing())
		}
	}

	// Allow reading only /proc/self (never /proc/<supervisor>/mem).
	rules = append(rules, landlock.RODirs("/proc/self").IgnoreIfMissing())

	// Standard minimal character devices.
	rules = append(rules, landlock.RWFiles(
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
	).IgnoreIfMissing())

	// Inside a mount namespace, /tmp is a private tmpfs mounted by bwrap.
	if cfg.InMountNS {
		tmpRule := landlock.RWDirs("/tmp").IgnoreIfMissing()
		if abi >= 2 {
			tmpRule = tmpRule.WithRefer()
		}
		rules = append(rules, tmpRule)
	}

	for _, b := range cfg.Binds {
		p := b.Src
		if cfg.InMountNS && b.Dest != "" {
			p = b.Dest
		}
		switch b.Mode {
		case BindRO:
			rules = append(rules, pathRulesForList([]string{p}, false, false, abi)...)
		case BindRW:
			rules = append(rules, pathRulesForList([]string{p}, true, false, abi)...)
		case BindDev:
			rules = append(rules, pathRulesForList([]string{p}, true, true, abi)...)
		}
	}

	for _, r := range cfg.Rules {
		rules = append(rules, pathRulesForList([]string{r.Path}, r.Write, r.IoctlDev, abi)...)
	}

	// Apply filesystem, IPC scope (ABI 6+) and TCP restriction (ABI 4+ for
	// NetNone) in a single ruleset so cross-directory renames (WithRefer) keep
	// working cleanly.
	llCfg := landlock.Config{
		HandledAccessFS: landlock.V6.HandledAccessFS,
		Scoped:          landlock.V6.Scoped,
	}
	if cfg.Net == NetNone {
		llCfg.HandledAccessNet = landlock.V4.HandledAccessNet
	}
	if err := llCfg.BestEffort().Restrict(rules...); err != nil {
		return fmt.Errorf("jail-exec: apply Landlock rules: %w. Try: check kernel Landlock support with host doctor", err)
	}
	return nil
}

// isLandlockableProcFD reports whether p is a /proc/self/fd/N path backed by a
// regular filesystem file rather than a pipe, socket or MNT_INTERNAL memfd.
func isLandlockableProcFD(p string) bool {
	if !isProcFDPath(p) {
		return false
	}
	target, err := os.Readlink(p)
	if err != nil || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "/memfd:") {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func pathRulesForList(paths []string, write, ioctlDev bool, abi int) []landlock.Rule {
	var out []landlock.Rule
	for _, p := range paths {
		if p == "" || (isProcFDPath(p) && !isLandlockableProcFD(p)) {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		var r landlock.FSRule
		if fi.IsDir() {
			if write {
				r = landlock.RWDirs(p).IgnoreIfMissing()
				if abi >= 2 {
					r = r.WithRefer()
				}
			} else {
				r = landlock.RODirs(p).IgnoreIfMissing()
			}
		} else {
			if write {
				r = landlock.RWFiles(p).IgnoreIfMissing()
			} else {
				r = landlock.ROFiles(p).IgnoreIfMissing()
			}
		}
		if ioctlDev && abi >= 5 {
			r = r.WithIoctlDev()
		}
		out = append(out, r)
	}
	return out
}
