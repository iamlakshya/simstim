package mutagen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/provider"
)

// maxDaemonSockBytes leaves headroom below macOS's 104-byte UNIX_PATH_MAX for
// Mutagen's <dataDir>/daemon/daemon.sock socket path.
const maxDaemonSockBytes = 96

// DataDir returns the private MUTAGEN_DATA_DIRECTORY for stateDir, falling
// back to a short private folder under XDG_RUNTIME_DIR or /tmp when stateDir
// would make Mutagen's daemon socket path exceed UNIX_PATH_MAX.
func DataDir(stateDir string) string {
	clean := filepath.Clean(stateDir)
	candidate := filepath.Join(clean, "mutagen")
	if runtime.GOOS == "windows" || len(filepath.Join(candidate, "daemon", "daemon.sock")) <= maxDaemonSockBytes {
		return candidate
	}
	sum := sha256.Sum256([]byte(clean))
	tag := hex.EncodeToString(sum[:4])
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" && filepath.IsAbs(rt) {
		alt := filepath.Join(rt, brand.Name+"-m-"+tag)
		if len(filepath.Join(alt, "daemon", "daemon.sock")) <= maxDaemonSockBytes {
			return alt
		}
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("%s-m-%d-%s", brand.Name, os.Getuid(), tag))
}

// WriteSSHWrappers creates private ssh and scp shims inside dataDir/sshbin
// that route Mutagen's OpenSSH calls through `<exe> mutagen-ssh` and
// `<exe> mutagen-scp` using the client's generated ssh-config file.
func WriteSSHWrappers(dataDir, exePath, cfgPath, homesPath string) (string, error) {
	if err := ensurePrivateDir(dataDir); err != nil {
		return "", fmt.Errorf("prepare Mutagen data dir: %w", err)
	}
	binDir := filepath.Join(dataDir, "sshbin")
	if err := ensurePrivateDir(binDir); err != nil {
		return "", fmt.Errorf("create Mutagen ssh wrapper dir: %w", err)
	}
	if runtime.GOOS == "windows" {
		sshBody, scpBody, err := renderWindowsWrappers(exePath, cfgPath, homesPath)
		if err != nil {
			return "", err
		}
		if err := writeExecAtomic(filepath.Join(binDir, "ssh.cmd"), []byte(sshBody)); err != nil {
			return "", err
		}
		if err := writeExecAtomic(filepath.Join(binDir, "scp.cmd"), []byte(scpBody)); err != nil {
			return "", err
		}
		return binDir, nil
	}
	sshBody := fmt.Sprintf("#!/bin/sh\nexec %s mutagen-ssh --config %s -- \"$@\"\n", posixQuote(exePath), posixQuote(cfgPath))
	scpBody := fmt.Sprintf("#!/bin/sh\nexec %s mutagen-scp --config %s --homes %s -- \"$@\"\n", posixQuote(exePath), posixQuote(cfgPath), posixQuote(homesPath))
	if err := writeExecAtomic(filepath.Join(binDir, "ssh"), []byte(sshBody)); err != nil {
		return "", err
	}
	if err := writeExecAtomic(filepath.Join(binDir, "scp"), []byte(scpBody)); err != nil {
		return "", err
	}
	return binDir, nil
}

func renderWindowsWrappers(exePath, cfgPath, homesPath string) (sshBody, scpBody string, err error) {
	qExe, err := cmdQuote(exePath)
	if err != nil {
		return "", "", err
	}
	qCfg, err := cmdQuote(cfgPath)
	if err != nil {
		return "", "", err
	}
	qHomes, err := cmdQuote(homesPath)
	if err != nil {
		return "", "", err
	}
	sshBody = fmt.Sprintf("@echo off\r\nsetlocal DisableDelayedExpansion\r\n%s mutagen-ssh --config %s -- %%*\r\n", qExe, qCfg)
	scpBody = fmt.Sprintf("@echo off\r\nsetlocal DisableDelayedExpansion\r\n%s mutagen-scp --config %s --homes %s -- %%*\r\n", qExe, qCfg, qHomes)
	return sshBody, scpBody, nil
}

func cmdQuote(s string) (string, error) {
	if strings.ContainsAny(s, "\"\r\n\x00") {
		return "", fmt.Errorf("path %q contains characters unsafe for a Windows command wrapper", s)
	}
	return `"` + strings.ReplaceAll(s, "%", "%%") + `"`, nil
}

// sshOptionTakesValue lists OpenSSH `ssh` single-letter flags that consume
// the following argv element when not attached to the flag itself.
var sshOptionTakesValue = map[byte]bool{
	'B': true, 'b': true, 'c': true, 'D': true, 'E': true, 'e': true,
	'F': true, 'I': true, 'i': true, 'J': true, 'L': true, 'l': true,
	'm': true, 'O': true, 'o': true, 'p': true, 'P': true, 'Q': true,
	'R': true, 'S': true, 'W': true, 'w': true,
}

// scpOptionTakesValue lists OpenSSH `scp` single-letter flags that consume
// the following argv element.
var scpOptionTakesValue = map[byte]bool{
	'c': true, 'D': true, 'F': true, 'i': true, 'J': true,
	'l': true, 'o': true, 'P': true, 'S': true, 'X': true,
}

func sshConfigArgs(cfgPath string) []string {
	if cfgPath == "" {
		return nil
	}
	args := []string{"-F", cfgPath}
	kh := filepath.Join(filepath.Dir(cfgPath), "known_hosts")
	if fi, err := os.Stat(kh); err == nil && !fi.IsDir() {
		args = append(args, "-o", "UserKnownHostsFile="+quoteSSHConfigPath(kh))
	}
	return args
}

func quoteSSHConfigPath(p string) string {
	if strings.ContainsAny(p, " \t\"") {
		return `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
	}
	return p
}

// BuildSSHWrapArgs rewrites Mutagen's `ssh` arguments so OpenSSH reads cfgPath
// (`-F <cfgPath>`) and executes remote commands from the session's `$HOME`
// (where Mutagen installs `.mutagen/agents/<ver>/mutagen-agent`) rather than
// the session workspace directory.
func BuildSSHWrapArgs(cfgPath string, args []string) []string {
	cfgArgs := sshConfigArgs(cfgPath)
	out := make([]string, 0, len(args)+len(cfgArgs))
	out = append(out, cfgArgs...)
	destIdx := findFirstOperand(args, sshOptionTakesValue)
	if destIdx < 0 || destIdx+1 >= len(args) {
		return append(out, args...)
	}
	out = append(out, args[:destIdx+1]...)
	remoteCmd := strings.Join(args[destIdx+1:], " ")
	out = append(out, `cd "$HOME" && `+remoteCmd)
	return out
}

// BuildSCPWrapArgs rewrites Mutagen's `scp` arguments so OpenSSH reads cfgPath
// (`-F <cfgPath>`) over SFTP (`-s`) and copies Mutagen's temporary agent
// staging file into the session's remote `$HOME` instead of the workspace.
func BuildSCPWrapArgs(cfgPath string, lookupHome func(target string) string, args []string) []string {
	cfgArgs := sshConfigArgs(cfgPath)
	out := make([]string, 0, len(args)+len(cfgArgs)+1)
	out = append(out, cfgArgs...)
	hasS := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-s" {
			hasS = true
			break
		}
	}
	if !hasS {
		out = append(out, "-s")
	}
	firstOp := findFirstOperand(args, scpOptionTakesValue)
	if firstOp < 0 {
		return append(out, args...)
	}
	out = append(out, args[:firstOp]...)
	for _, op := range args[firstOp:] {
		out = append(out, rewriteSCPRemoteOperand(op, lookupHome))
	}
	return out
}

func rewriteSCPRemoteOperand(op string, lookupHome func(target string) string) string {
	target, remotePath, ok := strings.Cut(op, ":")
	if !ok || target == "" || strings.Contains(target, "/") || strings.HasPrefix(remotePath, "/") {
		return op
	}
	if !isSafeMutagenAgentRel(remotePath) || lookupHome == nil {
		return op
	}
	home := strings.TrimRight(strings.TrimSpace(lookupHome(target)), "/")
	if home == "" || !strings.HasPrefix(home, "/") {
		return op
	}
	return target + ":" + home + "/" + remotePath
}

func isSafeMutagenAgentRel(rel string) bool {
	if !strings.HasPrefix(rel, ".mutagen") || strings.ContainsAny(rel, "/\\ \t\r\n\x00") || strings.Contains(rel, "..") {
		return false
	}
	return len(rel) <= 128
}

func findFirstOperand(args []string, takesVal map[byte]bool) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return i + 1
			}
			return -1
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return i
		}
		// Single short option with separate value (e.g. "-o", "ConnectTimeout=5").
		if len(a) == 2 && takesVal[a[1]] {
			i++
		}
	}
	return -1
}

// RunSSHWrap executes the system `ssh` binary with BuildSSHWrapArgs, wiring
// stdin, stdout and stderr straight through.
func RunSSHWrap(ctx context.Context, cfgPath string, args []string) error {
	wrapped := BuildSSHWrapArgs(cfgPath, args)
	cmd := exec.CommandContext(ctx, "ssh", wrapped...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return wrapExecExit(cmd.Run())
}

// RunSCPWrap executes the system `scp` binary with BuildSCPWrapArgs, looking
// up the session's remote HOME in homesPath (or probing via ssh once if absent).
func RunSCPWrap(ctx context.Context, cfgPath, homesPath string, args []string) error {
	lookup := func(target string) string {
		if h := LookupSessionHome(homesPath, target); h != "" {
			return h
		}
		return probeRemoteHome(ctx, cfgPath, target)
	}
	wrapped := BuildSCPWrapArgs(cfgPath, lookup, args)
	cmd := exec.CommandContext(ctx, "scp", wrapped...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return wrapExecExit(cmd.Run())
}

func probeRemoteHome(ctx context.Context, cfgPath, target string) string {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := sshConfigArgs(cfgPath)
	args = append(args, "-oBatchMode=yes", "-oConnectTimeout=5", target, `printf %s "$HOME"`)
	cmd := exec.CommandContext(pctx, "ssh", args...)
	cmd.WaitDelay = mutagenWaitDelay
	out := provider.NewLimitedBuffer(maxSSHProbeOutputBytes).WithOnOverflow(cancel)
	errb := provider.NewTailBuffer(provider.MaxStderrBytes)
	cmd.Stdout = out
	cmd.Stderr = errb
	if err := cmd.Run(); err != nil || out.Overflowed() {
		return ""
	}
	home := strings.TrimSpace(out.String())
	if !strings.HasPrefix(home, "/") || strings.ContainsAny(home, "\r\n\x00") {
		return ""
	}
	return home
}

func wrapExecExit(err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee
	}
	return fmt.Errorf("run ssh wrapper: %w", err)
}

func posixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ExitCodeFromError extracts a process exit code from err if available.
func ExitCodeFromError(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
