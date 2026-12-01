package image

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/Microsoft/hcsshim/ext4/tar2ext4"
)

// AgentsDiskFormat names the filesystem image format of a built agents disk.
const (
	AgentsFormatEROFS = "erofs"
	AgentsFormatExt4  = "ext4"
)

func agentsDiskCaps(opts AgentsDiskOptions) (maxBytes int64, maxEntries int) {
	maxBytes = opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxAgentsDiskBytes
	}
	maxEntries = opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = MaxAgentsDiskEntries
	}
	return maxBytes, maxEntries
}

// resolveAgentsBuilder picks mkfs.erofs when available (preferred per reuse.md)
// or pure-Go hcsshim tar2ext4 when opts.AllowExt4Fallback is enabled (spec 20.4).
func resolveAgentsBuilder(opts AgentsDiskOptions) (mkfsBin, format string, err error) {
	if opts.MkfsErofs != "" {
		return opts.MkfsErofs, AgentsFormatEROFS, nil
	}
	if p, ok := findMkfsErofs(); ok {
		return p, AgentsFormatEROFS, nil
	}
	if opts.AllowExt4Fallback {
		return "", AgentsFormatExt4, nil
	}
	return "", "", agentsDiskError(
		"mkfs.erofs is not installed on this host",
		"Install erofs-utils (for example, `sudo apt-get install erofs-utils`).",
		exec.ErrNotFound,
	)
}

func findMkfsErofs() (string, bool) {
	if p, err := exec.LookPath("mkfs.erofs"); err == nil {
		return p, true
	}
	// On Debian and Ubuntu, mkfs.erofs lives in /usr/sbin which non-root PATH
	// often omits; check standard sbin locations only when PATH is non-empty
	// and not an isolated test override without standard system directories.
	pathEnv := os.Getenv("PATH")
	if !strings.Contains(pathEnv, "/usr/bin") && !strings.Contains(pathEnv, "/bin") {
		return "", false
	}
	for _, p := range []string{"/usr/sbin/mkfs.erofs", "/sbin/mkfs.erofs"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}

func runMkfsErofs(ctx context.Context, mkfsBin, outPath string, plan *agentsPlan) error {
	args := []string{
		"--tar=f",
		fmt.Sprintf("--force-uid=%d", agentsUID),
		fmt.Sprintf("--force-gid=%d", agentsGID),
		"-U", "clear",
		"-T", "0",
		"--mkfs-time",
		"--preserve-mtime",
		"--quiet",
		outPath,
	}
	cmd := exec.CommandContext(ctx, mkfsBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("open mkfs.erofs pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return agentsDiskError(fmt.Sprintf("start mkfs.erofs: %v", err), "", err)
	}

	writeErr := writeAgentsTar(ctx, stdin, plan)
	closeErr := stdin.Close()
	waitErr := cmd.Wait()

	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("close mkfs.erofs stdin: %w", closeErr)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return agentsDiskError("mkfs.erofs failed: "+msg, "", waitErr)
	}
	return nil
}

// runTar2Ext4 builds a deterministic read-only ext4 agents disk (without
// dm-verity) using hcsshim's tar2ext4.Convert when mkfs.erofs is absent.
func runTar2Ext4(ctx context.Context, outPath string, plan *agentsPlan, maxBytes int64) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("build ext4 agents disk: %w", err)
	}
	f, err := os.OpenFile(outPath, os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp ext4 agents disk: %w", err)
	}
	pr, pw := io.Pipe()
	stopCancel := context.AfterFunc(ctx, func() {
		cerr := ctx.Err()
		_ = pw.CloseWithError(cerr)
		_ = pr.CloseWithError(cerr)
	})
	defer stopCancel()

	writeErrCh := make(chan error, 1)
	go func() {
		werr := writeAgentsTar(ctx, pw, plan)
		_ = pw.CloseWithError(werr)
		writeErrCh <- werr
	}()

	convErr := tar2ext4.Convert(pr, f, tar2ext4.MaximumDiskSize(maxBytes))
	_ = pr.Close()
	writeErr := <-writeErrCh
	if cerr := ctx.Err(); cerr != nil {
		_ = f.Close()
		return fmt.Errorf("build ext4 agents disk: %w", cerr)
	}
	syncErr := f.Sync()
	closeErr := f.Close()

	if writeErr != nil {
		return writeErr
	}
	if convErr != nil {
		return agentsDiskError(fmt.Sprintf("convert agents tar to ext4: %v", convErr), "", convErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync ext4 agents disk: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close ext4 agents disk: %w", closeErr)
	}
	return nil
}

func agentsDiskExt(format string) string {
	if format == AgentsFormatExt4 {
		return ".img"
	}
	return ".erofs"
}

func cutAgentsDiskName(name string) (hexName string, ok bool) {
	for _, ext := range []string{".erofs", ".img"} {
		if h, found := strings.CutSuffix(name, ext); found && isHex64(h) {
			return h, true
		}
	}
	return "", false
}
