package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/pkg/sftp"
)

const (
	sshFxpReaddir = 12
	sshFxpStatus  = 101
	sshFxpName    = 104
	sshFxFailure  = 4

	// Matches pkg/sftp's 256 KiB wire packet cap so a hostile peer cannot force
	// unbounded draining or buffering on a single SSH_FXP_NAME packet.
	maxSFTPReadDirPacketBytes = 256 << 10

	sftpReadDirTooBigStatusMsg = "directory listing exceeded budget"
)

var (
	errSFTPReadDirTooBig = errors.New("SFTP directory listing exceeded entry budget")
	sftpReadDirGuards    sync.Map // *sftp.Client -> *sftpReadDirGuard
)

// newBoundedSFTPClientPipe constructs a pkg/sftp client whose wire framing is
// monitored by an sftpReadDirGuard so readDirBounded stops receiving and
// decoding directory entries as soon as the traversal budget is exhausted.
func newBoundedSFTPClientPipe(rd io.Reader, wr io.WriteCloser) (*sftp.Client, error) {
	guard := newSFTPReadDirGuard()
	sc, err := sftp.NewClientPipe(guard.wrapReader(rd), guard.wrapWriter(wr))
	if err != nil {
		return nil, fmt.Errorf("start sftp client: %w", err)
	}
	sftpReadDirGuards.Store(sc, guard)
	return sc, nil
}

func unregisterSFTPReadDirGuard(sc *sftp.Client) {
	if sc != nil {
		sftpReadDirGuards.Delete(sc)
	}
}

func readDirBounded(sc *sftp.Client, dir string, budget *walkBudget) ([]os.FileInfo, error) {
	return runReadDirBounded(sc, dir, budget, func() ([]os.FileInfo, error) {
		return sc.ReadDir(dir)
	})
}

func readDirBoundedContext(ctx context.Context, sc *sftp.Client, dir string, budget *walkBudget) ([]os.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	return runReadDirBounded(sc, dir, budget, func() ([]os.FileInfo, error) {
		return sc.ReadDirContext(ctx, dir)
	})
}

func runReadDirBounded(sc *sftp.Client, dir string, budget *walkBudget, readFn func() ([]os.FileInfo, error)) ([]os.FileInfo, error) {
	if v, ok := sftpReadDirGuards.Load(sc); ok {
		guard := v.(*sftpReadDirGuard)
		finish := guard.begin(budget.remaining())
		list, err := readFn()
		exceeded := finish()
		if exceeded {
			return nil, budget.tooBigError()
		}
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", dir, err)
		}
		if err := budget.visit(len(list)); err != nil {
			return nil, err
		}
		return list, nil
	}
	list, err := readFn()
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	if err := budget.visit(len(list)); err != nil {
		return nil, err
	}
	return list, nil
}

type sftpReadDirGuard struct {
	opMu sync.Mutex

	mu         sync.Mutex
	readdirIDs map[uint32]struct{}
	active     bool
	limit      int
	seen       int
	packets    int
	exceeded   bool
}

func newSFTPReadDirGuard() *sftpReadDirGuard {
	return &sftpReadDirGuard{
		readdirIDs: make(map[uint32]struct{}),
	}
}

func (g *sftpReadDirGuard) begin(limit int) func() bool {
	g.opMu.Lock()
	g.mu.Lock()
	g.active = true
	g.limit = max(limit, 0)
	g.seen = 0
	g.packets = 0
	g.exceeded = false
	g.mu.Unlock()
	return func() bool {
		g.mu.Lock()
		exceeded := g.exceeded
		g.active = false
		g.exceeded = false
		g.mu.Unlock()
		g.opMu.Unlock()
		return exceeded
	}
}

func (g *sftpReadDirGuard) trackReaddir(id uint32) {
	g.mu.Lock()
	g.readdirIDs[id] = struct{}{}
	g.mu.Unlock()
}

func (g *sftpReadDirGuard) consumeReaddir(id uint32) bool {
	g.mu.Lock()
	_, ok := g.readdirIDs[id]
	if ok {
		delete(g.readdirIDs, id)
	}
	g.mu.Unlock()
	return ok
}

func (g *sftpReadDirGuard) recordNameBatch(pktLen, count uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active {
		return true
	}
	if pktLen > maxSFTPReadDirPacketBytes {
		g.exceeded = true
		return false
	}
	g.packets++
	// Allow up to 2 extra entries in the wire count for "." and "..", which
	// pkg/sftp filters out after decoding; exact accounting still runs in
	// budget.visit(len(list)). Reject zero-entry batches so a hostile peer
	// cannot spin indefinitely without consuming the budget.
	if count == 0 || g.packets > g.limit+4 || int64(g.seen)+int64(count) > int64(g.limit)+2 {
		g.exceeded = true
		return false
	}
	g.seen += int(count)
	return true
}

func (g *sftpReadDirGuard) wrapWriter(wr io.WriteCloser) io.WriteCloser {
	return &sftpGuardWriter{wr: wr, guard: g}
}

func (g *sftpReadDirGuard) wrapReader(rd io.Reader) io.Reader {
	return &sftpGuardReader{rd: rd, guard: g}
}

type sftpGuardWriter struct {
	wr       io.WriteCloser
	guard    *sftpReadDirGuard
	mu       sync.Mutex
	hdr      [9]byte
	hdrN     int
	hdrNeed  int
	pktTotal int64
	rem      int64
}

func (w *sftpGuardWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.observe(p)
	w.mu.Unlock()
	return w.wr.Write(p) //nolint:wrapcheck // io.Writer pass-through for pkg/sftp
}

func (w *sftpGuardWriter) Close() error {
	return w.wr.Close() //nolint:wrapcheck // io.Closer pass-through for pkg/sftp
}

func (w *sftpGuardWriter) observe(p []byte) {
	for len(p) > 0 {
		if w.rem > 0 {
			skip := min(int64(len(p)), w.rem)
			w.rem -= skip
			p = p[skip:]
			continue
		}
		if w.hdrN < 4 {
			take := min(4-w.hdrN, len(p))
			copy(w.hdr[w.hdrN:], p[:take])
			w.hdrN += take
			p = p[take:]
			if w.hdrN < 4 {
				continue
			}
			pktLen := int64(binary.BigEndian.Uint32(w.hdr[:4]))
			w.pktTotal = 4 + pktLen
			w.hdrNeed = int(min(9, w.pktTotal))
			if w.hdrNeed == 4 {
				w.hdrN = 0
				continue
			}
		}
		take := min(w.hdrNeed-w.hdrN, len(p))
		copy(w.hdr[w.hdrN:], p[:take])
		w.hdrN += take
		p = p[take:]
		if w.hdrN == w.hdrNeed {
			if w.hdrNeed >= 9 && w.hdr[4] == sshFxpReaddir {
				id := binary.BigEndian.Uint32(w.hdr[5:9])
				w.guard.trackReaddir(id)
			}
			w.rem = w.pktTotal - int64(w.hdrNeed)
			w.hdrN = 0
		}
	}
}

type sftpGuardReader struct {
	rd      io.Reader
	guard   *sftpReadDirGuard
	pending []byte
	passRem int64
}

func (r *sftpGuardReader) Read(p []byte) (int, error) {
	for {
		if len(r.pending) > 0 {
			n := copy(p, r.pending)
			r.pending = r.pending[n:]
			return n, nil
		}
		if r.passRem > 0 {
			if int64(len(p)) > r.passRem {
				p = p[:r.passRem]
			}
			n, err := r.rd.Read(p)
			r.passRem -= int64(n)
			return n, err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
		}
		if err := r.nextPacket(); err != nil {
			return 0, err
		}
	}
}

func (r *sftpGuardReader) nextPacket() error {
	var hdr [13]byte
	if _, err := io.ReadFull(r.rd, hdr[:4]); err != nil {
		return err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	if pktLen == 0 {
		r.pending = append(r.pending[:0], hdr[:4]...)
		return nil
	}
	if pktLen < 5 {
		if _, err := io.ReadFull(r.rd, hdr[4:4+pktLen]); err != nil {
			return err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
		}
		r.pending = append(r.pending[:0], hdr[:4+pktLen]...)
		return nil
	}
	if _, err := io.ReadFull(r.rd, hdr[4:9]); err != nil {
		return err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
	}
	pktType := hdr[4]
	pktID := binary.BigEndian.Uint32(hdr[5:9])
	isReaddir := r.guard.consumeReaddir(pktID)
	if !isReaddir || pktType != sshFxpName || pktLen < 9 {
		r.pending = append(r.pending[:0], hdr[:9]...)
		r.passRem = int64(pktLen) - 5
		return nil
	}
	if _, err := io.ReadFull(r.rd, hdr[9:13]); err != nil {
		return err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
	}
	count := binary.BigEndian.Uint32(hdr[9:13])
	if !r.guard.recordNameBatch(pktLen, count) {
		if pktLen > maxSFTPReadDirPacketBytes {
			return errSFTPReadDirTooBig
		}
		if _, err := io.CopyN(io.Discard, r.rd, int64(pktLen)-9); err != nil {
			return err //nolint:wrapcheck // io.Reader pass-through for pkg/sftp
		}
		r.pending = appendSFTPStatusFailure(r.pending[:0], pktID)
		return nil
	}
	r.pending = append(r.pending[:0], hdr[:13]...)
	r.passRem = int64(pktLen) - 9
	return nil
}

func appendSFTPStatusFailure(dst []byte, id uint32) []byte {
	const (
		msgLen = uint32(len(sftpReadDirTooBigStatusMsg))
		pktLen = uint32(1 + 4 + 4 + 4 + len(sftpReadDirTooBigStatusMsg) + 4)
	)
	dst = binary.BigEndian.AppendUint32(dst, pktLen)
	dst = append(dst, sshFxpStatus)
	dst = binary.BigEndian.AppendUint32(dst, id)
	dst = binary.BigEndian.AppendUint32(dst, sshFxFailure)
	dst = binary.BigEndian.AppendUint32(dst, msgLen)
	dst = append(dst, sftpReadDirTooBigStatusMsg...)
	dst = binary.BigEndian.AppendUint32(dst, 0)
	return dst
}
