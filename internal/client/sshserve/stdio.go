package sshserve

import (
	"bytes"
	"context"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "stdio" }

type stdioConn struct {
	r io.Reader
	w io.Writer
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.r.Read(p) }  //nolint:wrapcheck // net.Conn pass-through over stdio
func (c *stdioConn) Write(p []byte) (int, error) { return c.w.Write(p) } //nolint:wrapcheck // net.Conn pass-through over stdio
func (c *stdioConn) Close() error {
	if cl, ok := c.w.(io.Closer); ok {
		return cl.Close() //nolint:wrapcheck // net.Conn pass-through over stdio
	}
	return nil
}
func (c *stdioConn) LocalAddr() net.Addr              { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr             { return stdioAddr{} }
func (c *stdioConn) SetDeadline(time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(time.Time) error { return nil }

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
