//go:build linux

package nitro

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

func checkNitroRW(path string) error {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	_ = unix.Close(fd)
	return nil
}

func readDeviceMeta(path string) DeviceMeta {
	fi, err := os.Stat(path)
	if err != nil {
		return DeviceMeta{}
	}
	meta := DeviceMeta{Mode: fi.Mode().String()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uidStr := strconv.FormatUint(uint64(st.Uid), 10)
		gidStr := strconv.FormatUint(uint64(st.Gid), 10)
		if u, err := user.LookupId(uidStr); err == nil && u.Username != "" {
			meta.Owner = u.Username
		} else {
			meta.Owner = uidStr
		}
		if g, err := user.LookupGroupId(gidStr); err == nil && g.Name != "" {
			meta.Group = g.Name
		} else {
			meta.Group = gidStr
		}
	}
	return meta
}
