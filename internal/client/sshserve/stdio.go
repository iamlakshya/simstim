package sshserve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "stdio" }

type stdioConn struct {
	r         io.Reader
	w         io.Writer
	closeOnce sync.Once
	closeErr  error
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.r.Read(p) }  //nolint:wrapcheck // net.Conn pass-through over stdio
func (c *stdioConn) Write(p []byte) (int, error) { return c.w.Write(p) } //nolint:wrapcheck // net.Conn pass-through over stdio

func (c *stdioConn) Close() error {
	c.closeOnce.Do(func() {
		if d, ok := c.r.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = d.SetReadDeadline(time.Now())
		}
		var rErr, wErr error
		if cl, ok := c.r.(io.Closer); ok {
			rErr = cl.Close()
		}
		if cl, ok := c.w.(io.Closer); ok {
			wErr = cl.Close()
		}
		c.closeErr = errors.Join(rErr, wErr)
	})
	return c.closeErr
}

func (c *stdioConn) LocalAddr() net.Addr  { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr { return stdioAddr{} }

func (c *stdioConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *stdioConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if err := d.SetReadDeadline(t); err != nil && !errors.Is(err, os.ErrNoDeadline) {
			return err
		}
	}
	return nil
}

func (c *stdioConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if err := d.SetWriteDeadline(t); err != nil && !errors.Is(err, os.ErrNoDeadline) {
			return err
		}
	}
	return nil
}

// ServeStdio serves SSH over in and out for OpenSSH ProxyCommand.
func ServeStdio(ctx context.Context, in io.Reader, out io.Writer, hostKey ssh.Signer, backend Backend) error {
	if in == nil {
		in = bytes.NewReader(nil)
	}
	if out == nil {
		out = io.Discard
	}
	return Serve(ctx, &stdioConn{r: in, w: out}, hostKey, backend)
}
