package sshserve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/stdiopoll"
)

type (
	readDeadliner  interface{ SetReadDeadline(time.Time) error }
	writeDeadliner interface{ SetWriteDeadline(time.Time) error }
)

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "stdio" }

type stdioConn struct {
	r         io.Reader
	w         io.Writer
	extra     []io.Closer
	closeOnce sync.Once
	closeErr  error
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.r.Read(p) }  //nolint:wrapcheck // net.Conn pass-through over stdio
func (c *stdioConn) Write(p []byte) (int, error) { return c.w.Write(p) } //nolint:wrapcheck // net.Conn pass-through over stdio

// sameInterfaceValue reports whether a and b hold equal comparable values
// without panicking when either dynamic value is uncomparable (including a
// value-type struct containing an interface field that holds a slice, map or
// func).
func sameInterfaceValue(a, b any) bool {
	if a == nil || b == nil {
		return a == b
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return a == b
}

func (c *stdioConn) Close() error {
	c.closeOnce.Do(func() {
		if d, ok := c.r.(readDeadliner); ok {
			_ = d.SetReadDeadline(time.Now())
		}
		if d, ok := c.w.(writeDeadliner); ok {
			_ = d.SetWriteDeadline(time.Now())
		}
		var errs []error
		if cl, ok := c.r.(io.Closer); ok && !stdiopoll.IsProcessStdio(c.r) {
			errs = append(errs, cl.Close())
		}
		if cl, ok := c.w.(io.Closer); ok && !stdiopoll.IsProcessStdio(c.w) && !sameInterfaceValue(c.w, c.r) {
			errs = append(errs, cl.Close())
		}
		for _, cl := range c.extra {
			if err := cl.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				errs = append(errs, err)
			}
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

func (c *stdioConn) LocalAddr() net.Addr  { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr { return stdioAddr{} }

func (c *stdioConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *stdioConn) SetReadDeadline(t time.Time) error {
	d, ok := c.r.(readDeadliner)
	if !ok {
		return os.ErrNoDeadline
	}
	return d.SetReadDeadline(t)
}

func (c *stdioConn) SetWriteDeadline(t time.Time) error {
	d, ok := c.w.(writeDeadliner)
	if !ok {
		return os.ErrNoDeadline
	}
	return d.SetWriteDeadline(t)
}

func isInterruptibleReader(r io.Reader) bool {
	if d, ok := r.(readDeadliner); ok {
		if err := d.SetReadDeadline(time.Time{}); err == nil {
			return true
		}
	}
	_, ok := r.(io.Closer)
	return ok
}

func appendOriginalCloser(extra []io.Closer, f *os.File) []io.Closer {
	if stdiopoll.IsProcessStdio(f) {
		return extra
	}
	for _, existing := range extra {
		if existing == f {
			return extra
		}
	}
	return append(extra, f)
}

// ServeStdio serves SSH over in and out for OpenSSH ProxyCommand.
// Non-nil input streams must support closing or read deadlines so handshake
// timeouts and context cancellation can unblock reads. Process standard
// streams (os.Stdin, os.Stdout, os.Stderr) are promoted to pollable duplicates
// on Unix and are never closed by ServeStdio.
func ServeStdio(ctx context.Context, in io.Reader, out io.Writer, hostKey ssh.Signer, backend Backend) error {
	var extra []io.Closer
	var releases []func() error
	defer func() {
		for _, rel := range releases {
			_ = rel()
		}
	}()
	if in == nil {
		in = bytes.NewReader(nil)
	} else if f, ok := in.(*os.File); ok {
		pf, release, err := stdiopoll.Promote(f, true)
		if err != nil {
			return err
		}
		in = pf
		if release != nil {
			releases = append(releases, release)
			extra = appendOriginalCloser(extra, f)
		}
	} else if !isInterruptibleReader(in) {
		return fmt.Errorf("stdio input stream %T must support closing or read deadlines", in)
	}

	if out == nil {
		out = io.Discard
	} else if f, ok := out.(*os.File); ok {
		pf, release, err := stdiopoll.Promote(f, false)
		if err != nil {
			if cl, ok := in.(io.Closer); ok && !stdiopoll.IsProcessStdio(in) {
				_ = cl.Close()
			}
			for _, cl := range extra {
				_ = cl.Close()
			}
			return err
		}
		out = pf
		if release != nil {
			releases = append(releases, release)
			extra = appendOriginalCloser(extra, f)
		}
	}

	conn := &stdioConn{r: in, w: out, extra: extra}
	defer func() { _ = conn.Close() }()
	return Serve(ctx, conn, hostKey, backend)
}
