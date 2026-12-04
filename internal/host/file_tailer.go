package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/iamlakshya/simstim/internal/diag"
)

// readBoundedLine reads one '\n'-terminated line from r, capping buffered
// bytes at maxBytes. Lines longer than maxBytes are discarded up to the next
// '\n' or EOF without allocating extra memory; rawLen always reports the exact
// byte count consumed so callers keep accurate file offsets.
func readBoundedLine(r *bufio.Reader, maxBytes int) (line []byte, complete, oversized bool, rawLen int64, err error) {
	var buf []byte
	for {
		frag, ferr := r.ReadSlice('\n')
		rawLen += int64(len(frag))
		if !oversized {
			if len(buf)+len(frag) > maxBytes {
				buf = nil
				oversized = true
			} else if len(frag) > 0 {
				buf = append(buf, frag...)
			}
		}
		if ferr == nil {
			return buf, true, oversized, rawLen, nil
		}
		if errors.Is(ferr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(ferr, io.EOF) {
			return buf, false, oversized, rawLen, io.EOF
		}
		return buf, false, oversized, rawLen, fmt.Errorf("read line: %w", ferr)
	}
}

// boundedFileTailer incrementally tails one plain file with single-open
// rotation detection, bounded chunk reads, and a bounded partial-line buffer.
type boundedFileTailer struct {
	path              string
	offset            int64
	inode             uint64
	maxChunkBytes     int64
	maxLineBytes      int
	partial           []byte
	droppingOversized bool

	activeFile      *os.File
	activeInfo      os.FileInfo
	activeRemaining int64
}

// Close releases any file descriptor retained across bounded drain batches.
func (t *boundedFileTailer) Close() error {
	if t == nil || t.activeFile == nil {
		return nil
	}
	f := t.activeFile
	t.activeFile = nil
	t.activeInfo = nil
	t.activeRemaining = 0
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", t.path, err)
	}
	return nil
}

func (t *boundedFileTailer) openForDrain() (*os.File, os.FileInfo, int64, error) {
	if t.activeFile != nil {
		return t.activeFile, t.activeInfo, t.activeRemaining, nil
	}
	f, err := diag.OpenPlain(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, 0, nil
		}
		return nil, nil, 0, fmt.Errorf("open %s: %w", t.path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, 0, fmt.Errorf("stat %s: %w", t.path, err)
	}
	ino := fileInode(fi)
	if (t.inode != 0 && ino != 0 && ino != t.inode) || fi.Size() < t.offset {
		t.offset = 0
		t.inode = ino
		t.partial = nil
		t.droppingOversized = false
	}
	remaining := fi.Size() - t.offset
	if remaining <= 0 {
		_ = f.Close()
		return nil, nil, 0, nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, nil, 0, fmt.Errorf("seek %s: %w", t.path, err)
	}
	t.inode = ino
	t.activeFile = f
	t.activeInfo = fi
	t.activeRemaining = remaining
	return f, fi, remaining, nil
}

func (t *boundedFileTailer) hasPendingRotation() bool {
	fi, err := os.Lstat(t.path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	ino := fileInode(fi)
	return (t.inode != 0 && ino != 0 && ino != t.inode) || fi.Size() < t.offset
}

// drain reads at most maxChunkBytes from t.path, honouring ctx cancellation,
// and retains the opened file descriptor across batches until its captured
// unread range is drained so log rotation between batches never drops records.
func (t *boundedFileTailer) drain(ctx context.Context, onLine func(line []byte, oversized bool, fi os.FileInfo) error) (more bool, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	f, fi, remaining, err := t.openForDrain()
	if err != nil || f == nil {
		return false, err
	}
	maxChunk := t.maxChunkBytes
	if maxChunk <= 0 {
		maxChunk = maxSessionLogFileBytes
	}
	maxLine := t.maxLineBytes
	if maxLine <= 0 {
		maxLine = maxSessionLogRedactBytes
	}

	batchLimit := min(remaining, maxChunk)
	readTotal, err := t.readBatch(ctx, f, batchLimit, maxLine, fi, onLine)
	if err != nil {
		_ = t.Close()
		return false, err
	}
	if remaining > batchLimit && readTotal >= batchLimit {
		t.activeRemaining = remaining - readTotal
		return true, nil
	}
	_ = t.Close()
	return t.hasPendingRotation(), nil
}

func (t *boundedFileTailer) readBatch(ctx context.Context, f io.Reader, batchLimit int64, maxLine int, fi os.FileInfo, onLine func(line []byte, oversized bool, fi os.FileInfo) error) (int64, error) {
	buf := make([]byte, min(batchLimit, int64(64<<10)))
	lr := io.LimitReader(f, batchLimit)
	var readTotal int64
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return readTotal, err
			}
		}
		n, rerr := lr.Read(buf)
		readTotal += int64(n)
		if n > 0 {
			if err := t.consumeChunk(buf[:n], maxLine, fi, onLine); err != nil {
				return readTotal, err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return readTotal, nil
			}
			return readTotal, fmt.Errorf("read %s: %w", t.path, rerr)
		}
	}
}

func (t *boundedFileTailer) drainAll(ctx context.Context, onLine func(line []byte, oversized bool, fi os.FileInfo) error) error {
	defer func() { _ = t.Close() }()
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		more, err := t.drain(ctx, onLine)
		if err != nil || !more {
			return err
		}
	}
}

func (t *boundedFileTailer) consumeChunk(data []byte, maxLine int, fi os.FileInfo, onLine func(line []byte, oversized bool, fi os.FileInfo) error) error {
	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			t.offset += int64(len(data))
			if !t.droppingOversized {
				if len(t.partial)+len(data) > maxLine {
					t.partial = nil
					t.droppingOversized = true
				} else {
					t.partial = append(t.partial, data...)
				}
			}
			return nil
		}
		chunk := data[:idx+1]
		data = data[idx+1:]
		t.offset += int64(len(chunk))
		if t.droppingOversized || len(t.partial)+len(chunk) > maxLine {
			t.partial = nil
			t.droppingOversized = false
			if err := onLine(nil, true, fi); err != nil {
				return err
			}
			continue
		}
		t.partial = append(t.partial, chunk...)
		line := t.partial
		t.partial = nil
		if err := onLine(line, false, fi); err != nil {
			return err
		}
	}
	return nil
}

// openBoundedTailReader returns a buffered reader capped to the newest
// maxFileBytes of f. When size exceeds maxFileBytes, it seeks to the tail
// window and discards the partial leading line before returning.
func openBoundedTailReader(f *os.File, size, maxFileBytes int64, maxLineBytes int, label string) (r *bufio.Reader, offset int64, done bool, err error) {
	if size > maxFileBytes {
		offset = size - maxFileBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, 0, false, fmt.Errorf("seek %s: %w", label, err)
		}
	}
	r = bufio.NewReaderSize(io.LimitReader(f, maxFileBytes), 64<<10)
	if offset == 0 {
		return r, 0, false, nil
	}
	// Discard the partial first line after seeking into the tail window.
	_, complete, _, rawLen, rerr := readBoundedLine(r, maxLineBytes)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return nil, 0, false, fmt.Errorf("scan %s: %w", label, rerr)
	}
	offset += rawLen
	if !complete || errors.Is(rerr, io.EOF) {
		return r, offset, true, nil
	}
	return r, offset, false, nil
}

// tailRing retains at most limit most recent items in chronological order.
type tailRing[T any] struct {
	limit   int
	items   []T
	head    int
	wrapped bool
}

func (r *tailRing[T]) push(v T) {
	if r.limit <= 0 {
		return
	}
	if len(r.items) < r.limit {
		r.items = append(r.items, v)
		return
	}
	r.items[r.head] = v
	r.head = (r.head + 1) % r.limit
	r.wrapped = true
}

func (r *tailRing[T]) entries() []T {
	if r.items == nil {
		return []T{}
	}
	if !r.wrapped {
		return r.items
	}
	out := make([]T, 0, r.limit)
	out = append(out, r.items[r.head:]...)
	out = append(out, r.items[:r.head]...)
	return out
}
