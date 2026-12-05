//go:build !unix

package sdk

import (
	"io"
	"os"
)

func dupPollableStderrFile(io.Writer) *os.File { return nil }
