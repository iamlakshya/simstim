//go:build !unix

package host

import (
	"io"
	"os"
)

func prepareBridgeStdio(in io.Reader, out io.Writer) (io.Reader, io.Writer, func()) {
	return in, out, func() {}
}

func promoteStdioFile(f *os.File, _ bool) (*os.File, func()) {
	return f, nil
}
