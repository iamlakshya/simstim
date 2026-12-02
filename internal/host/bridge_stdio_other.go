//go:build !unix

package host

import "io"

func prepareBridgeStdio(in io.Reader, out io.Writer) (io.Reader, io.Writer, func()) {
	return in, out, func() {}
}
