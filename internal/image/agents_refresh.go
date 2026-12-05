package image

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"github.com/Microsoft/hcsshim/ext4/tar2ext4"
)

// AgentsDiskFormat names the filesystem image format of a built agents disk.
const (
	AgentsFormatEROFS  = "erofs"
	AgentsFormatExt4   = "ext4"
	maxMkfsStderrBytes = 64 << 10
	readDirBatchSize   = 1024
)

var errAgentsSourceChanged = errors.New("agent source file changed during build")

type cappedBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
	cut   bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.cut = true
		return len(p), nil
	}
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.cut = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cut {
		return b.buf.String() + "... (truncated)"
	}
	return b.buf.String()
}

func isBrokenPipeErr(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.EPIPE)
}

func readDirBounded(ctx context.Context, f *os.File, kind, rel string, maxTotal, remaining int) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list %s folder %s: %w", kind, rel, err)
		}
		rem := remaining - len(out)
		if rem <= 0 {
			extra, rerr := f.ReadDir(1)
			if len(extra) > 0 {
				return nil, agentsDiskError(fmt.Sprintf("%s's install folders hold more than %d files", kind, maxTotal), "", nil)
			}
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return nil, agentsDiskError(fmt.Sprintf("list %s folder %s: %v", kind, rel, rerr), "", rerr)
			}
			return out, nil
		}
		batch, rerr := f.ReadDir(min(readDirBatchSize, rem))
		out = append(out, batch...)
		if errors.Is(rerr, io.EOF) {
			return out, nil
		}
		if rerr != nil {
			return nil, agentsDiskError(fmt.Sprintf("list %s folder %s: %v", kind, rel, rerr), "", rerr)
		}
	}
}

func writePlannedRegularFile(ctx context.Context, tw *tar.Writer, hdr *tar.Header, e agentTarEntry) error {
	f, err := e.root.Open(e.relPath)
	if err != nil {
		return agentsDiskError(fmt.Sprintf("open %s: %v", e.name, err), "", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return agentsDiskError(fmt.Sprintf("stat %s: %v", e.name, err), "", err)
	}
	if !matchesPlannedStat(st, e) {
		return fmt.Errorf("%w: %s", errAgentsSourceChanged, e.name)
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write agents tar header %q: %w", e.name, err)
	}
	if err := copyNContext(ctx, tw, f, e.size); err != nil {
		return fmt.Errorf("copy %s into agents tar: %w", e.name, err)
	}
	var extra [1]byte
	if n, rerr := f.Read(extra[:]); n > 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
		return fmt.Errorf("%w: %s grew while reading", errAgentsSourceChanged, e.name)
	}
	stAfter, err := f.Stat()
	if err != nil {
		return agentsDiskError(fmt.Sprintf("stat %s after read: %v", e.name, err), "", err)
	}
	if !matchesPlannedStat(stAfter, e) {
		return fmt.Errorf("%w: %s changed while reading", errAgentsSourceChanged, e.name)
	}
	return nil
}

func matchesPlannedStat(st fs.FileInfo, e agentTarEntry) bool {
	if !st.Mode().IsRegular() || st.Size() != e.size || !st.ModTime().UTC().Equal(e.modTime) {
		return false
	}
	ctimeNS, ino := statIdentity(st)
	return ctimeNS == e.ctimeNS && ino == e.ino
}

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
	stderr := &cappedBuffer{limit: maxMkfsStderrBytes}
	cmd.Stderr = stderr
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

	if writeErr != nil && !isBrokenPipeErr(writeErr) {
		return writeErr
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return agentsDiskError("mkfs.erofs failed: "+msg, "", waitErr)
	}
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("close mkfs.erofs stdin: %w", closeErr)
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

	if writeErr != nil && !isBrokenPipeErr(writeErr) {
		return writeErr
	}
	if convErr != nil {
		return agentsDiskError(fmt.Sprintf("convert agents tar to ext4: %v", convErr), "", convErr)
	}
	if writeErr != nil {
		return writeErr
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
