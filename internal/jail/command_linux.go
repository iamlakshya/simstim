//go:build linux

package jail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

type deps struct {
	fs             jailFS
	userns         func(ctx context.Context, bwrapPath string) bool
	bwrapMemfdExec func(ctx context.Context, bwrapPath string) bool
	execTempDirs   func() []string
	fstatfsFlags   func(fd int) (int64, error)
	landlockABI    func() int
	bwrapVer       func(ctx context.Context, bwrapPath string) string
	selfExe        func() (string, error)
}

func defaultDeps() deps {
	return deps{
		fs:             defaultJailFS,
		userns:         defaultUsernsForPath,
		bwrapMemfdExec: defaultBwrapMemfdExec,
		execTempDirs:   defaultExecTempDirs,
		fstatfsFlags:   fdStatfsFlags,
		landlockABI:    landlockKernelABI,
		bwrapVer:       BwrapVersion,
		selfExe:        os.Executable,
	}
}

func (d deps) execDirs() []string {
	if d.execTempDirs != nil {
		return d.execTempDirs()
	}
	return defaultExecTempDirs()
}

func (d deps) statfsFlags() func(int) (int64, error) {
	if d.fstatfsFlags != nil {
		return d.fstatfsFlags
	}
	return fdStatfsFlags
}

var (
	usernsOnce sync.Once
	usernsOK   bool
	usernsPath string
)

func defaultUserns() bool {
	usernsOnce.Do(func() {
		usernsPath, _ = exec.LookPath("bwrap")
		if usernsPath == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		usernsOK = probeUserNS(ctx, usernsPath)
	})
	return usernsOK
}

func defaultUsernsForPath(ctx context.Context, bwrapPath string) bool {
	ok := defaultUserns()
	if bwrapPath == "" || bwrapPath == usernsPath {
		return ok
	}
	return probeUserNS(ctx, bwrapPath)
}

// probeUserNS checks whether bubblewrap can create a user namespace and mount
// a tmpfs in it, without reading any sysctl.
func probeUserNS(ctx context.Context, bwrapPath string) bool {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return probeUserNSWith(tctx, bwrapPath, userNSProbeDeps{
		lookPath: exec.LookPath,
		runCmd: func(c context.Context, name string, args ...string) error {
			_, err := procrun.RunCmd(c, name, args...)
			return err
		},
	})
}

func commandWithDeps(ctx context.Context, s Spec, d deps) (*exec.Cmd, error) {
	if err := validateSpec(s, d.fs); err != nil {
		return nil, err
	}

	bwrapPath := s.BwrapPath
	if bwrapPath == "" && d.fs.lookPath != nil {
		if p, err := d.fs.lookPath("bwrap"); err == nil {
			bwrapPath = p
		}
	}

	if bwrapPath != "" && d.userns != nil && d.userns(ctx, bwrapPath) {
		return commandBwrap(ctx, s, bwrapPath, d)
	}
	return commandNoUserNS(ctx, s, d)
}

func commandBwrap(ctx context.Context, s Spec, bwrapPath string, d deps) (*exec.Cmd, error) {
	bpfBytes, err := SeccompBPF(s.Seccomp, s.Net)
	if err != nil {
		return nil, err
	}
	secFile, err := MemFile("jail-seccomp", bpfBytes)
	if err != nil {
		return nil, fmt.Errorf("jail: stage seccomp filter: %w", err)
	}

	secFD := 3 + len(s.Files)
	extraFiles := make([]*os.File, 0, len(s.Files)+3)
	extraFiles = append(extraFiles, s.Files...)
	extraFiles = append(extraFiles, secFile)

	disableUserNS := false
	if d.bwrapVer != nil {
		disableUserNS = BwrapSupportsDisableUserNS(d.bwrapVer(ctx, bwrapPath))
	}

	targetPath := resolveTargetPath(s.Argv[0], d.fs)
	stagedFile, err := maybeStageMemfdExec(ctx, targetPath, s.Files, bwrapPath, true, d)
	if err != nil {
		closeOwnedExtras(extraFiles[len(s.Files):])
		return nil, err
	}
	stagedExecFD := false
	if stagedFile != nil {
		stagedNum := 3 + len(extraFiles)
		extraFiles = append(extraFiles, stagedFile)
		targetPath = "/proc/self/fd/" + strconv.Itoa(stagedNum)
		stagedExecFD = true
	}

	launchSpec := s
	if len(s.Rules) > 0 {
		helperExe, herr := resolveExecHelper(s.ExecHelper, d)
		if herr != nil {
			closeOwnedExtras(extraFiles[len(s.Files):])
			return nil, herr
		}
		cfgFile, cerr := stageExecConfig(execConfig{
			TargetPath:         targetPath,
			CloseTargetFD:      stagedExecFD,
			Argv:               slices.Clone(s.Argv),
			Env:                buildEnvList(s.Env),
			Net:                s.Net,
			Binds:              slices.Clone(s.Binds),
			Rules:              slices.Clone(s.Rules),
			Profile:            s.Seccomp,
			InMountNS:          true,
			SkipSeccomp:        true,
			InheritedFileCount: len(s.Files),
		})
		if cerr != nil {
			closeOwnedExtras(extraFiles[len(s.Files):])
			return nil, cerr
		}
		cfgFD := 3 + len(extraFiles)
		extraFiles = append(extraFiles, cfgFile)

		launchSpec = s
		// Keep the original target binary visible inside bwrap alongside the helper.
		if filepath.IsAbs(targetPath) && !isSystemPath(targetPath) && !isProcFDPath(targetPath) {
			launchSpec.Binds = append(slices.Clone(s.Binds), Bind{Src: targetPath, Dest: targetPath, Mode: BindRO})
		}
		launchSpec.Argv = []string{helperExe, ExecSubcommand, "--config-fd", strconv.Itoa(cfgFD)}
	} else if stagedExecFD {
		launchSpec.Argv = slices.Clone(s.Argv)
		launchSpec.Argv[0] = targetPath
	}

	args, err := buildBwrapArgsWithFS(launchSpec, secFD, disableUserNS, d.fs)
	if err != nil {
		closeOwnedExtras(extraFiles[len(s.Files):])
		return nil, err
	}

	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.ExtraFiles = extraFiles
	return cmd, nil
}

func commandNoUserNS(ctx context.Context, s Spec, d deps) (*exec.Cmd, error) {
	abi := 0
	if d.landlockABI != nil {
		abi = d.landlockABI()
	}
	if err := checkNoUserNSLandlockABI(abi); err != nil {
		return nil, err
	}
	if err := checkNoUserNSBinds(s.Binds); err != nil {
		return nil, err
	}
	helperExe, err := resolveExecHelper(s.ExecHelper, d)
	if err != nil {
		return nil, err
	}
	targetPath := resolveTargetPath(s.Argv[0], d.fs)
	if !filepath.IsAbs(targetPath) {
		return nil, fmt.Errorf("jail: could not find executable %q on PATH. Try: pass an absolute path or install the program", s.Argv[0])
	}

	extraFiles := make([]*os.File, 0, len(s.Files)+2)
	extraFiles = append(extraFiles, s.Files...)

	stagedFile, err := maybeStageMemfdExec(ctx, targetPath, s.Files, "", false, d)
	if err != nil {
		return nil, err
	}
	stagedExecFD := false
	if stagedFile != nil {
		stagedNum := 3 + len(extraFiles)
		extraFiles = append(extraFiles, stagedFile)
		targetPath = "/proc/self/fd/" + strconv.Itoa(stagedNum)
		stagedExecFD = true
	}

	env := buildEnvList(s.Env)
	cfgFile, err := stageExecConfig(execConfig{
		TargetPath:         targetPath,
		CloseTargetFD:      stagedExecFD,
		Argv:               slices.Clone(s.Argv),
		Env:                env,
		Net:                s.Net,
		Binds:              slices.Clone(s.Binds),
		Rules:              slices.Clone(s.Rules),
		Profile:            s.Seccomp,
		InMountNS:          false,
		SkipSeccomp:        false,
		InheritedFileCount: len(s.Files),
	})
	if err != nil {
		closeOwnedExtras(extraFiles[len(s.Files):])
		return nil, err
	}

	cfgFD := 3 + len(extraFiles)
	extraFiles = append(extraFiles, cfgFile)

	cmd := exec.CommandContext(ctx, helperExe, ExecSubcommand, "--config-fd", strconv.Itoa(cfgFD))
	cmd.Dir = s.Dir
	cmd.Env = env
	cmd.ExtraFiles = extraFiles
	return cmd, nil
}

func resolveExecHelper(override string, d deps) (string, error) {
	if override != "" {
		if !filepath.IsAbs(override) {
			return "", fmt.Errorf("jail: exec helper %q must be an absolute path. Try: pass an absolute helper path", override)
		}
		return filepath.Clean(override), nil
	}
	if d.selfExe == nil {
		return "", errors.New("jail: cannot resolve host helper executable. Try: set Spec.ExecHelper")
	}
	exe, err := d.selfExe()
	if err != nil {
		return "", fmt.Errorf("jail: locate host helper executable: %w. Try: set Spec.ExecHelper", err)
	}
	return filepath.Clean(exe), nil
}

func stageExecConfig(cfg execConfig) (*os.File, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("jail: encode exec config: %w", err)
	}
	f, err := MemFile("jail-config", b)
	if err != nil {
		return nil, fmt.Errorf("jail: stage exec config: %w", err)
	}
	return f, nil
}

func closeOwnedExtras(files []*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func maybeStageMemfdExec(ctx context.Context, targetPath string, files []*os.File, bwrapPath string, inBwrap bool, d deps) (*os.File, error) {
	idx, ok := procFDTargetIndex(targetPath, files)
	if !ok {
		return nil, nil
	}
	src := files[idx]
	if !isMemfdFile(src) {
		return nil, nil
	}
	needStage := !isFileExecutable(src)
	if !needStage && inBwrap {
		needStage = d.bwrapMemfdExec == nil || !d.bwrapMemfdExec(ctx, bwrapPath)
	}
	if !needStage {
		return nil, nil
	}
	return stageUnlinkedExecFromFD(src, d.execDirs(), d.statfsFlags())
}

// BwrapVersion returns the installed bubblewrap version string (for example
// "0.9.0"), or "" if bwrap is unavailable.
func BwrapVersion(ctx context.Context, bwrapPath string) string {
	if bwrapPath == "" {
		var err error
		bwrapPath, err = exec.LookPath("bwrap")
		if err != nil {
			return ""
		}
	}
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := procrun.RunCmd(vctx, bwrapPath, "--version")
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if len(fields) >= 2 && strings.EqualFold(fields[0], "bubblewrap") {
		return fields[1]
	}
	return strings.TrimSpace(string(out))
}

// MemFile creates an anonymous readable non-executable file holding data,
// backed by memfd on Linux (falling back to an unlinked temp file if
// memfd_create is unavailable).
func MemFile(name string, data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_NOEXEC_SEAL)
	if errors.Is(err, unix.EINVAL) {
		fd, err = unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	}
	if err == nil {
		f := os.NewFile(uintptr(fd), name)
		if _, werr := f.Write(data); werr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("write memfd %s: %w", name, werr)
		}
		if _, serr := f.Seek(0, 0); serr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("seek memfd %s: %w", name, serr)
		}
		return f, nil
	}
	f, err := os.CreateTemp("", "jail-"+name+"-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file %s: %w", name, err)
	}
	_ = os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write temp file %s: %w", name, err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek temp file %s: %w", name, err)
	}
	return f, nil
}
