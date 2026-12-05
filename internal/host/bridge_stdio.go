package host

import (
	"io"
	"os"

	"github.com/iamlakshya/simstim/internal/stdiopoll"
)

// prepareBridgeStdio promotes inherited blocking Unix pipe or socket *os.File
// streams to non-blocking pollable duplicates registered with Go's netpoller so
// read/write deadlines and Close interrupt blocked syscalls cleanly without
// closing process stdio descriptors.
func prepareBridgeStdio(in io.Reader, out io.Writer) (io.Reader, io.Writer, func()) {
	var closers []func()
	if w, ok := in.(*watched); ok {
		if f, ok := w.in.(*os.File); ok {
			if pf, clean := promoteStdioFile(f, true); clean != nil {
				w.in = pf
				closers = append(closers, clean)
			}
		}
	} else if f, ok := in.(*os.File); ok {
		if pf, clean := promoteStdioFile(f, true); clean != nil {
			in = pf
			closers = append(closers, clean)
		}
	}
	if f, ok := out.(*os.File); ok {
		if pf, clean := promoteStdioFile(f, false); clean != nil {
			out = pf
			closers = append(closers, clean)
		}
	}
	return in, out, func() {
		for _, fn := range closers {
			fn()
		}
	}
}

func promoteStdioFile(f *os.File, forRead bool) (*os.File, func()) {
	pf, release, err := stdiopoll.Promote(f, forRead)
	if err != nil || release == nil {
		return f, nil
	}
	return pf, func() { _ = release() }
}
