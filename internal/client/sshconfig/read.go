package sshconfig

import (
	"fmt"
	"io"
)

const (
	maxSSHConfigBytes int64 = 1 << 20
	maxHostKeyBytes   int64 = 64 << 10
)

func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	f, err := openRegularNoBlock(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s exceeds size limit of %d bytes", path, limit)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds size limit of %d bytes", path, limit)
	}
	return b, nil
}
