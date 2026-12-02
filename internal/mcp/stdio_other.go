//go:build !unix

package mcp

import "os"

func prepareStdioFile(f *os.File, _ bool) (*os.File, bool) {
	return f, false
}
