//go:build !unix

package client

import (
	"fmt"
	"io"
	"os"
)

func wrapNonPollableStdinFile(f *os.File) (io.Reader, func(), func(), error) {
	info, err := f.Stat()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("stat stdin file: %w", err)
	}
	if info.Mode().IsRegular() {
		return f, nil, nil, nil
	}
	return f, func() { _ = f.Close() }, nil, nil
}
