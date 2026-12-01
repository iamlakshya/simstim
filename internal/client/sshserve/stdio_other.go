//go:build !unix

package sshserve

import "os"

func prepareStdioFile(f *os.File, _ bool) (*os.File, func() error, error) {
	return f, nil, nil
}
