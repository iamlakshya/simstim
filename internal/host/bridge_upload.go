package host

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// MaxUpload is the largest file a client may upload.
const MaxUpload = 16 << 20

const defaultUploadIdle = 2 * time.Minute

// uploadIdle is how long an upload waits for its next frame, in
// nanoseconds. Zero falls back to defaultUploadIdle; tests swap it.
var uploadIdle atomic.Int64

func uploadIdleDuration() time.Duration {
	if v := uploadIdle.Load(); v > 0 {
		return time.Duration(v)
	}
	return defaultUploadIdle
}

// afterUploadUntracked runs in tests right after an upload is removed from
// b.uploads and b.umu is unlocked, before its file is removed or finalised.
var afterUploadUntracked atomic.Pointer[func()]

// beforeUploadReclaimWait runs in tests right before reclaimUploadsAt(true)
// waits on b.uploadsWG.
var beforeUploadReclaimWait atomic.Pointer[func()]

func runAfterUploadUntracked() {
	if f := afterUploadUntracked.Load(); f != nil && *f != nil {
		(*f)()
	}
}

func runBeforeUploadReclaimWait() {
	if f := beforeUploadReclaimWait.Load(); f != nil && *f != nil {
		(*f)()
	}
}

// upload is one upload that has begun and not ended: its temporary file in
// the session's paste folder, and the hash of what came so far.
type upload struct {
	session  string
	name     string
	size     int64
	f        *os.File
	n        int64
	h        hash.Hash
	writeErr error
	// For walled sessions, the upload streams through the supervisor socket
	// instead of writing directly to paths.PasteDir on the host.
	supMu     sync.Mutex
	supConn   net.Conn
	supW      *proto.Writer
	supR      *bufio.Reader
	supFailed atomic.Bool
	// idle reclaims the upload when no frame of it comes for uploadIdleDuration.
	idle *time.Timer
}

// drop closes the upload's file or supervisor stream and removes any temp file.
func (u *upload) drop() {
	u.idle.Stop()
	if u.supConn != nil {
		u.supMu.Lock()
		closeSupervisorUploadConn(u.supConn, u.supR)
		u.supMu.Unlock()
		return
	}
	if u.f != nil {
		_ = u.f.Close()
		_ = os.Remove(u.f.Name())
	}
}

func closeSupervisorUploadConn(conn net.Conn, r *bufio.Reader) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if r != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r, 64<<10))
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
	}
	_ = conn.Close()
}

// reclaimUploadsAt drops every upload that has begun and not ended. When
// stop is true, the bridge takes no more uploads after it and waits until
// every in-flight removal or finalisation has finished on disk.
func (b *bridge) reclaimUploadsAt(stop bool) {
	b.umu.Lock()
	if stop {
		b.uploadsDone = true
	}
	gone := b.uploads
	b.uploads = map[uint64]*upload{}
	b.umu.Unlock()
	if len(gone) > 0 {
		runAfterUploadUntracked()
	}
	for _, u := range gone {
		u.drop()
		b.uploadsWG.Done()
	}
	if stop {
		runBeforeUploadReclaimWait()
		b.uploadsWG.Wait()
	}
}

func (b *bridge) reclaimUploads() { b.reclaimUploadsAt(false) }

// reclaimBridgesUploads drops the unfinished uploads of every bridge of
// this process, and takes no more, as one that exits without its defers
// does first.
func reclaimBridgesUploads() {
	liveBridges.Range(func(k, _ any) bool {
		k.(*bridge).reclaimUploadsAt(true)
		return true
	})
}

// reclaimUpload drops the upload id, if it is still u.
func (b *bridge) reclaimUpload(id uint64, u *upload) {
	b.umu.Lock()
	if b.uploads[id] != u {
		b.umu.Unlock()
		return
	}
	delete(b.uploads, id)
	b.umu.Unlock()
	runAfterUploadUntracked()
	u.drop()
	b.uploadsWG.Done()
}

func (b *bridge) uploadBegin(ctx context.Context, p []byte) {
	var u proto.UploadBegin
	if err := json.Unmarshal(p, &u); err != nil {
		return
	}
	fail := func(err error) { b.reply(u.ID, nil, err) }
	if !validID(u.Session) {
		fail(UserError("not_found", "no session "+u.Session, "List sessions to find its ID."))
		return
	}
	if u.Size < 0 || u.Size > MaxUpload {
		fail(UserError("too_big", "the file is larger than 16 MiB", "Upload a file of 16 MiB or less."))
		return
	}
	// A client sends one upload at a time: one that began before and never
	// ended, its client gave up.
	b.reclaimUploads()
	m, err := LoadManifest(u.Session)
	if err != nil {
		fail(UserError("not_found", "no session "+u.Session, "List sessions to find its ID."))
		return
	}
	if usesSupervisor(m) {
		if b.uploadBeginWalled(ctx, u, p, isWallNone(m)) {
			return
		}
	}
	dir := paths.PasteDir(u.Session)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		fail(err)
		return
	}
	cleanOld(dir, 24*time.Hour)
	b.umu.Lock()
	if b.uploadsDone {
		b.umu.Unlock()
		return
	}
	f, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		b.umu.Unlock()
		fail(err)
		return
	}
	up := &upload{session: u.Session, name: safeName(u.Name), size: u.Size, f: f, h: sha256.New()}
	b.uploads[u.ID] = up
	b.uploadsWG.Add(1)
	up.idle = time.AfterFunc(uploadIdleDuration(), func() { b.reclaimUpload(u.ID, up) })
	b.umu.Unlock()
}

func (b *bridge) uploadChunk(p []byte) {
	id, data, err := proto.DecodeChunk(p)
	if err != nil {
		return
	}
	b.umu.Lock()
	u := b.uploads[id]
	if u == nil {
		b.umu.Unlock()
		return
	}
	u.idle.Reset(uploadIdleDuration())
	u.n += int64(len(data))
	if u.n > MaxUpload {
		b.umu.Unlock()
		return
	}
	if u.supW != nil {
		// Release b.umu before writing to the supervisor socket so reclaimUpload
		// and bridge shutdown can never deadlock behind a stalled guest upload.
		b.umu.Unlock()
		if u.supFailed.Load() {
			return
		}
		u.supMu.Lock()
		_ = u.supConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := u.supW.Write(proto.TUploadChunk, p); err != nil {
			u.supFailed.Store(true)
			_ = u.supConn.Close()
		}
		u.supMu.Unlock()
		return
	}
	if u.writeErr == nil {
		if _, werr := u.f.Write(data); werr != nil {
			u.writeErr = werr
		}
	}
	_, _ = u.h.Write(data)
	b.umu.Unlock()
}

func (b *bridge) uploadEnd(p []byte) {
	var e proto.UploadEnd
	if err := json.Unmarshal(p, &e); err != nil {
		return
	}
	b.umu.Lock()
	u := b.uploads[e.ID]
	delete(b.uploads, e.ID)
	b.umu.Unlock()
	if u == nil {
		b.reply(e.ID, nil, UserError("upload", "unknown upload", "Start the upload again."))
		return
	}
	if u.supW != nil {
		b.uploadEndWalled(u, e, p)
		return
	}
	runAfterUploadUntracked()
	u.idle.Stop()
	chmodErr := u.f.Chmod(0o600)
	closeErr := u.f.Close()
	if ioErr := errors.Join(u.writeErr, chmodErr, closeErr); ioErr != nil {
		_ = os.Remove(u.f.Name())
		b.uploadsWG.Done()
		b.reply(e.ID, nil, UserError("upload", fmt.Sprintf("could not save upload: %v", ioErr), "Check free disk space on the host and try again."))
		return
	}
	sum := hex.EncodeToString(u.h.Sum(nil))
	if u.n != u.size || !strings.EqualFold(sum, e.SHA256) {
		_ = os.Remove(u.f.Name())
		b.uploadsWG.Done()
		b.reply(e.ID, nil, UserError("upload", "the upload was damaged in transit", "Try again."))
		return
	}
	final := filepath.Join(filepath.Dir(u.f.Name()), sum[:12]+"-"+u.name)
	if err := os.Rename(u.f.Name(), final); err != nil {
		_ = os.Remove(u.f.Name())
		b.uploadsWG.Done()
		b.reply(e.ID, nil, err)
		return
	}
	b.uploadsWG.Done()
	b.note("upload", int(u.n))
	b.reply(e.ID, proto.UploadResult{Path: final}, nil)
}

func (b *bridge) uploadBeginWalled(ctx context.Context, u proto.UploadBegin, raw []byte, allowDirectFallback bool) bool {
	fail := func(err error) { b.reply(u.ID, nil, err) }
	b.umu.Lock()
	if b.uploadsDone {
		b.umu.Unlock()
		return true
	}
	b.uploadsWG.Add(1)
	b.umu.Unlock()
	transferred := false
	defer func() {
		if !transferred {
			b.uploadsWG.Done()
		}
	}()

	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "unix", paths.Socket(u.Session))
	if err != nil {
		fail(UserError("upload", "session "+u.Session+" is not running", "Start or wake the session first."))
		return true
	}
	sw := proto.NewWriter(conn)
	sr := bufio.NewReaderSize(conn, 64<<10)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := sw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge"}); err != nil {
		_ = conn.Close()
		fail(err)
		return true
	}
	f, err := proto.Read(sr)
	if err != nil || f.Type != proto.THello {
		_ = conn.Close()
		fail(errors.New("the session's supervisor did not answer"))
		return true
	}
	var peerHello proto.Hello
	if allowDirectFallback && (json.Unmarshal(f.Payload, &peerHello) != nil || peerHello.Role != "supervisor") {
		// A pre-P6.3 unwalled session still running directly under a holder
		// keeps the direct paste path until it ends (isolation spec 21.6).
		_ = conn.Close()
		return false
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := sw.Write(proto.TUploadBegin, raw); err != nil {
		_ = conn.Close()
		fail(err)
		return true
	}
	if allowDirectFallback {
		// Wait for the none-driver supervisor's ready signal (TPong) so the
		// guest's temporary paste file exists before uploadBegin returns.
		rf, rerr := proto.Read(sr)
		if rerr != nil {
			closeSupervisorUploadConn(conn, sr)
			fail(UserError("upload", "the supervisor closed before preparing the upload", "Try again."))
			return true
		}
		if rf.Type == proto.TResponse {
			_ = conn.Close()
			var resp proto.Response
			if json.Unmarshal(rf.Payload, &resp) == nil && resp.Error != nil {
				fail(resp.Error)
			} else {
				fail(UserError("upload", "the upload failed", "Try again."))
			}
			return true
		}
		if rf.Type != proto.TPong {
			closeSupervisorUploadConn(conn, sr)
			fail(UserError("upload", "unexpected reply from supervisor", "Try again."))
			return true
		}
	}
	_ = conn.SetDeadline(time.Time{})
	b.umu.Lock()
	if b.uploadsDone {
		b.umu.Unlock()
		closeSupervisorUploadConn(conn, sr)
		return true
	}
	up := &upload{session: u.Session, name: safeName(u.Name), size: u.Size, supConn: conn, supW: sw, supR: sr}
	b.uploads[u.ID] = up
	transferred = true
	up.idle = time.AfterFunc(uploadIdleDuration(), func() { b.reclaimUpload(u.ID, up) })
	b.umu.Unlock()
	return true
}

func (b *bridge) uploadEndWalled(u *upload, e proto.UploadEnd, raw []byte) {
	runAfterUploadUntracked()
	u.idle.Stop()
	defer func() {
		_ = u.supConn.Close()
		b.uploadsWG.Done()
	}()
	if u.n > MaxUpload {
		closeSupervisorUploadConn(u.supConn, u.supR)
		b.reply(e.ID, nil, UserError("too_big", "the file is larger than 16 MiB", "Upload a smaller file."))
		return
	}
	if u.n != u.size {
		closeSupervisorUploadConn(u.supConn, u.supR)
		b.reply(e.ID, nil, UserError("upload", "the upload was damaged in transit", "Try again."))
		return
	}
	if u.supFailed.Load() {
		b.reply(e.ID, nil, UserError("upload", "the guest upload timed out or closed", "Try again."))
		return
	}
	u.supMu.Lock()
	_ = u.supConn.SetDeadline(time.Now().Add(15 * time.Second))
	writeErr := u.supW.Write(proto.TUploadEnd, raw)
	u.supMu.Unlock()
	if writeErr != nil {
		if resp, ok := readSupervisorUploadResponse(u.supConn, u.supR, 2*time.Second); ok {
			b.replySupervisorUploadResponse(e.ID, u.n, resp)
			return
		}
		b.reply(e.ID, nil, UserError("upload", writeErr.Error(), "Try again."))
		return
	}
	resp, ok := readSupervisorUploadResponse(u.supConn, u.supR, 15*time.Second)
	if !ok {
		b.reply(e.ID, nil, UserError("upload", "the supervisor closed the upload", "Try again."))
		return
	}
	b.replySupervisorUploadResponse(e.ID, u.n, resp)
}

func readSupervisorUploadResponse(conn net.Conn, r *bufio.Reader, timeout time.Duration) (proto.Response, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		f, err := proto.Read(r)
		if err != nil {
			return proto.Response{}, false
		}
		if f.Type != proto.TResponse {
			continue
		}
		var resp proto.Response
		if json.Unmarshal(f.Payload, &resp) != nil {
			return proto.Response{}, false
		}
		return resp, true
	}
}

func (b *bridge) replySupervisorUploadResponse(id uint64, n int64, resp proto.Response) {
	if !resp.OK {
		if resp.Error != nil {
			b.reply(id, nil, resp.Error)
		} else {
			b.reply(id, nil, UserError("upload", "the upload failed", "Try again."))
		}
		return
	}
	var res proto.UploadResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		b.reply(id, nil, UserError("upload", err.Error(), "Try again."))
		return
	}
	b.note("upload", int(n))
	b.reply(id, res, nil)
}
