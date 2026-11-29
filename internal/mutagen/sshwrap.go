package mutagen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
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

// HomesPath returns the JSON map file storing target -> remote HOME for
// mutagen-scp wrappers inside dataDir.
func HomesPath(dataDir string) string { return filepath.Join(dataDir, "homes.json") }

// SessionsPath returns the JSON registry of active sync sessions inside dataDir.
func SessionsPath(dataDir string) string { return filepath.Join(dataDir, "sessions.json") }

// SaveSessionHome records target -> remoteHome in homesPath atomically.
func SaveSessionHome(homesPath, target, remoteHome string) error {
	if target == "" || remoteHome == "" {
		return nil
	}
	m := loadHomes(homesPath)
	m[target] = remoteHome
	return writeJSONAtomic(homesPath, m)
}

// RemoveSessionHome removes target from homesPath.
func RemoveSessionHome(homesPath, target string) {
	if target == "" {
		return
	}
	m := loadHomes(homesPath)
	if _, ok := m[target]; !ok {
		return
	}
	delete(m, target)
	_ = writeJSONAtomic(homesPath, m)
}

// LookupSessionHome returns the recorded remote HOME for target, or "".
func LookupSessionHome(homesPath, target string) string {
	return loadHomes(homesPath)[target]
}

func loadHomes(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

// WriteSSHWrappers creates private ssh and scp shims inside dataDir/sshbin
// that route Mutagen's OpenSSH calls through `<exe> mutagen-ssh` and
// `<exe> mutagen-scp` using the client's generated ssh-config file.
func WriteSSHWrappers(dataDir, exePath, cfgPath, homesPath string) (string, error) {
	binDir := filepath.Join(dataDir, "sshbin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", fmt.Errorf("create Mutagen ssh wrapper dir: %w", err)
	}
	if runtime.GOOS == "windows" {
		sshBody := fmt.Sprintf("@echo off\r\n\"%s\" mutagen-ssh --config \"%s\" -- %%*\r\n", exePath, cfgPath)
		scpBody := fmt.Sprintf("@echo off\r\n\"%s\" mutagen-scp --config \"%s\" --homes \"%s\" -- %%*\r\n", exePath, cfgPath, homesPath)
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
	out, err := exec.CommandContext(pctx, "ssh", args...).Output()
	if err != nil {
		return ""
	}
	home := strings.TrimSpace(string(out))
	if !strings.HasPrefix(home, "/") || strings.ContainsAny(home, "\r\n\x00") {
		return ""
	}
	return home
}

func probeRemoteSessionPaths(ctx context.Context, cfgPath, target string) (home, pwd string) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := sshConfigArgs(cfgPath)
	args = append(args, "-oBatchMode=yes", "-oConnectTimeout=10", target, `printf '%s\n%s\n' "$HOME" "$PWD"`)
	out, err := exec.CommandContext(pctx, "ssh", args...).Output()
	if err != nil {
		return "", ""
	}
	lines := strings.Split(strings.TrimRight(string(out), "\r\n"), "\n")
	if len(lines) >= 1 {
		h := strings.TrimSpace(lines[0])
		if strings.HasPrefix(h, "/") && !strings.ContainsAny(h, "\r\n\x00") {
			home = h
		}
	}
	if len(lines) >= 2 {
		p := strings.TrimSpace(lines[1])
		if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n\x00") {
			pwd = p
		}
	}
	return home, pwd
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

func writeExecAtomic(dst string, data []byte) error {
	return writeFileModeAtomic(dst, data, 0o700)
}

func writeJSONAtomic(dst string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return writeFileModeAtomic(dst, append(b, '\n'), 0o600)
}

func writeFileModeAtomic(dst string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	keep = true
	return nil
}

// ExitCodeFromError extracts a process exit code from err if available.
func ExitCodeFromError(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
