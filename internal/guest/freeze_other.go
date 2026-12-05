//go:build !linux

package guest

import "errors"

func freezeMountFS(string) (any, error) {
	return nil, errors.New("filesystem freeze requires Linux")
}

func thawMountFS(any) error { return nil }
