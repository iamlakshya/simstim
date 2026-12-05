//go:build !linux

package host

import "os"

func reflinkFile(_, _ *os.File) (bool, error) {
	return false, nil
}

func copySparseExtents(_, _ *os.File, _ int64, _ func() error) (bool, error) {
	return false, nil
}

// CloneFileStrict reports reflinks unsupported on non-Linux hosts.
func CloneFileStrict(_, _ string) (bool, error) {
	return false, nil
}

// ProbeDirReflink reports reflinks unsupported on non-Linux hosts.
func ProbeDirReflink(dir string) (bool, string) {
	return false, probeDiskFS(dir)
}
