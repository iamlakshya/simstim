package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

// beforeCommitConvHook runs right before each staged conversation file is
// committed during PullSessionConversationOn. Nil in production; tests use it
// to simulate a concurrent local write or creation.
var beforeCommitConvHook func(destRel string)

var convPullMu sync.Mutex

type convLocalSnapshot struct {
	existed bool
	size    int64
	modTime time.Time
	sum     [sha256.Size]byte
}

type stagedConvFile struct {
	stagedFile
	written int64
	snap    convLocalSnapshot
}

type stagedConversations struct {
	items []stagedConvFile
	bytes int64
}

func cleanupStagedConv(root *os.Root, items []stagedConvFile, createdDirs []string) {
	for _, s := range items {
		_ = root.Remove(s.tmpRel)
	}
	cleanupEmptyDirs(root, createdDirs)
}

func cleanupEmptyDirs(root *os.Root, createdDirs []string) {
	for i := len(createdDirs) - 1; i >= 0; i-- {
		_ = root.Remove(createdDirs[i])
	}
}

func lockConvPullTarget(ctx context.Context, homeDir, targetDir string) (func(), error) {
	convPullMu.Lock()
	stateDir := storeFromContext(ctx).StateDir()
	if stateDir == "" {
		return func() { convPullMu.Unlock() }, nil
	}
	lockDir := filepath.Join(stateDir, "locks")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		convPullMu.Unlock()
		return nil, fmt.Errorf("create conversation lock folder: %w", err)
	}
	h := sha256.Sum256([]byte(filepath.Clean(homeDir) + "\x00" + targetDir))
	lp := filepath.Join(lockDir, "conv-"+hex.EncodeToString(h[:8])+".lock")
	unlock, err := lockPathContext(ctx, lp, 5*time.Second, true)
	if err != nil {
		convPullMu.Unlock()
		return nil, err
	}
	return func() {
		unlock()
		convPullMu.Unlock()
	}, nil
}

func commitStagedConversations(ctx context.Context, root *os.Root, homeDir, targetDir string, items []stagedConvFile, _ []string, force bool) (installed int, installedBytes int64, unchanged int, diverged []string, err error) {
	if len(items) == 0 {
		return 0, 0, 0, nil, nil
	}
	if !force {
		unlock, lerr := lockConvPullTarget(ctx, homeDir, targetDir)
		if lerr != nil {
			return 0, 0, 0, nil, lerr
		}
		defer unlock()
	}
	for _, st := range items {
		if beforeCommitConvHook != nil {
			beforeCommitConvHook(st.destRel)
		}
		if force {
			if rerr := root.Rename(st.tmpRel, st.destRel); rerr != nil {
				return installed, installedBytes, unchanged, diverged, fmt.Errorf("install conversation %s: %w", st.destRel, rerr)
			}
			installed++
			installedBytes += st.written
			continue
		}
		outcome, cerr := commitOneConvNoForce(root, st)
		if cerr != nil {
			return installed, installedBytes, unchanged, diverged, cerr
		}
		switch outcome {
		case convSkipNone:
			installed++
			installedBytes += st.written
		case convSkipUnchanged:
			unchanged++
		case convSkipDiverged:
			diverged = append(diverged, st.destRel)
		}
	}
	return installed, installedBytes, unchanged, diverged, nil
}

func commitOneConvNoForce(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	if !item.snap.existed {
		return linkOrSkipConcurrentConv(root, item)
	}
	st, err := root.Lstat(item.destRel)
	if errors.Is(err, fs.ErrNotExist) {
		return linkOrSkipConcurrentConv(root, item)
	}
	if err != nil {
		return convSkipNone, fmt.Errorf("inspect local conversation %s: %w", item.destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convNotRegularError(item.destRel)
	}
	curSum, err := hashRootFile(root, item.destRel)
	if err != nil {
		return convSkipNone, err
	}
	if st.Size() != item.snap.size || !st.ModTime().Equal(item.snap.modTime) || curSum != item.snap.sum {
		return classifyConcurrentConvChange(root, item)
	}
	if err := root.Rename(item.tmpRel, item.destRel); err != nil {
		return convSkipNone, fmt.Errorf("install conversation %s: %w", item.destRel, err)
	}
	return convSkipNone, nil
}

func linkOrSkipConcurrentConv(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	err := root.Link(item.tmpRel, item.destRel)
	if err == nil {
		_ = root.Remove(item.tmpRel)
		return convSkipNone, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return convSkipNone, fmt.Errorf("install conversation %s: %w", item.destRel, err)
	}
	return classifyConcurrentConvChange(root, item)
}

func classifyConcurrentConvChange(root *os.Root, item stagedConvFile) (convSkipKind, error) {
	st, err := root.Lstat(item.destRel)
	if err != nil {
		return convSkipNone, fmt.Errorf("inspect local conversation %s: %w", item.destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convNotRegularError(item.destRel)
	}
	equal, _, err := compareRootFiles(root, item.destRel, item.tmpRel)
	if err != nil {
		return convSkipNone, err
	}
	_ = root.Remove(item.tmpRel)
	if equal {
		return convSkipUnchanged, nil
	}
	return convSkipDiverged, nil
}

func convNotRegularError(destRel string) error {
	return &UserError{
		Msg:  fmt.Sprintf("refused local conversation target %s: it is not a regular file", CleanPath(destRel)),
		Hint: "Remove the symbolic link or conflicting entry on your laptop first.",
		Code: "cp_path",
		Kind: KindRefused,
	}
}

func hashRootFile(root *os.Root, rel string) ([sha256.Size]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("open local %s: %w", rel, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("hash local %s: %w", rel, err)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// compareReaders compares a against b in streaming chunks, reporting whether
// they are byte-identical (equal) and whether a is a prefix of b (aIsPrefix).
func compareReaders(a, b io.Reader, aLabel, bLabel string) (equal, aIsPrefix bool, err error) {
	abuf := make([]byte, 32<<10)
	bbuf := make([]byte, 32<<10)
	for {
		an, aerr := io.ReadFull(a, abuf)
		if aerr != nil && !errors.Is(aerr, io.EOF) && !errors.Is(aerr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read %s: %w", aLabel, aerr)
		}
		if an == 0 {
			bn, berr := io.ReadFull(b, bbuf[:1])
			if bn == 0 && errors.Is(berr, io.EOF) {
				return true, true, nil
			}
			if bn == 1 {
				return false, true, nil
			}
			return false, false, fmt.Errorf("read %s: %w", bLabel, berr)
		}
		bn, berr := io.ReadFull(b, bbuf[:an])
		if berr != nil && !errors.Is(berr, io.EOF) && !errors.Is(berr, io.ErrUnexpectedEOF) {
			return false, false, fmt.Errorf("read %s: %w", bLabel, berr)
		}
		if bn < an || !bytes.Equal(abuf[:an], bbuf[:bn]) {
			return false, false, nil
		}
	}
}

func compareRootFiles(root *os.Root, localRel, remoteTmpRel string) (equal, localIsPrefix bool, err error) {
	lf, err := root.Open(localRel)
	if err != nil {
		return false, false, fmt.Errorf("open local %s: %w", localRel, err)
	}
	defer lf.Close()
	rf, err := root.Open(remoteTmpRel)
	if err != nil {
		return false, false, fmt.Errorf("open staged %s: %w", remoteTmpRel, err)
	}
	defer rf.Close()
	return compareReaders(lf, rf, "local "+localRel, "staged "+remoteTmpRel)
}

func isRemoteConvUpdated(sc *sftp.Client, root *os.Root, rf remoteConvFile) bool {
	if root == nil {
		return true
	}
	st, err := root.Lstat(rf.destRel)
	if err != nil {
		return true
	}
	if st.Size() != rf.size {
		return true
	}
	same, err := remoteMatchesLocalFile(sc, root, rf.remotePath, rf.destRel)
	if err != nil {
		return true
	}
	return !same
}

func remoteMatchesLocalFile(sc *sftp.Client, root *os.Root, remotePath, localRel string) (bool, error) {
	lf, err := root.Open(localRel)
	if err != nil {
		return false, fmt.Errorf("open local %s: %w", localRel, err)
	}
	defer lf.Close()
	rf, err := sc.Open(remotePath)
	if err != nil {
		return false, fmt.Errorf("open remote %s: %w", remotePath, err)
	}
	defer rf.Close()
	equal, _, err := compareReaders(lf, rf, "local "+localRel, "remote "+remotePath)
	return equal, err
}

func classifyLocalConvOverlap(root *os.Root, destRel, tmpRel string, newSize int64, force bool) (convSkipKind, convLocalSnapshot, error) {
	st, err := root.Lstat(destRel)
	if errors.Is(err, fs.ErrNotExist) {
		return convSkipNone, convLocalSnapshot{}, nil
	}
	if err != nil {
		return convSkipNone, convLocalSnapshot{}, fmt.Errorf("inspect local conversation %s: %w", destRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return convSkipNone, convLocalSnapshot{}, convNotRegularError(destRel)
	}
	equal, isPrefix, err := compareRootFiles(root, destRel, tmpRel)
	if err != nil {
		return convSkipNone, convLocalSnapshot{}, err
	}
	if equal {
		return convSkipUnchanged, convLocalSnapshot{}, nil
	}
	var snap convLocalSnapshot
	if !force {
		sum, herr := hashRootFile(root, destRel)
		if herr != nil {
			return convSkipNone, convLocalSnapshot{}, herr
		}
		snap = convLocalSnapshot{
			existed: true,
			size:    st.Size(),
			modTime: st.ModTime(),
			sum:     sum,
		}
	}
	if force || isPrefix || !strings.HasSuffix(strings.ToLower(destRel), ".jsonl") {
		return convSkipNone, snap, nil
	}
	if st.Size() > 0 && newSize >= 0 {
		return convSkipDiverged, convLocalSnapshot{}, nil
	}
	return convSkipNone, snap, nil
}
