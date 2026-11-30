//go:build !linux

package nitro

import "errors"

func kernelRelease() string { return "" }

func checkNitroRW(string) error {
	return errors.New("nitro sandboxes are only available on Linux EC2 instances")
}

func readDeviceMeta(string) DeviceMeta { return DeviceMeta{} }
