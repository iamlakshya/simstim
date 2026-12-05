//go:build linux

package guest

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	evKeyType          = 1   // EV_KEY
	keyPowerCode       = 116 // KEY_POWER (ACPI power button)
	inputEventBytes    = 24  // 64-bit Linux struct input_event size
	genlIDCtrl         = 0x10
	ctrlCmdGetFamily   = 3
	ctrlAttrFamilyName = 2
	ctrlAttrMcastGrps  = 7
	ctrlAttrMcastName  = 1
	ctrlAttrMcastID    = 2
)

// watchACPIPowerButton subscribes to Linux's Generic Netlink "acpi_event"
// multicast group ("acpi_mc_group") so ACPI power-button presses from
// ch-remote power-button work even on kernels built without CONFIG_INPUT_EVDEV.
func watchACPIPowerButton(onPower func()) func() {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return func() {}
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return func() {}
	}
	groupID, ok := resolveGenlMulticastGroup(fd, "acpi_event", "acpi_mc_group")
	if !ok {
		_ = unix.Close(fd)
		return func() {}
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, int(groupID)); err != nil {
		_ = unix.Close(fd)
		return func() {}
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return func() {}
	}
	return watchACPIPowerFile(os.NewFile(uintptr(fd), "acpi-netlink"), onPower)
}

func watchACPIPowerFile(f *os.File, onPower func()) func() {
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		buf := make([]byte, 4096)
		for {
			n, rerr := f.Read(buf)
			if rerr != nil {
				return
			}
			if bytes.Contains(buf[:n], []byte("button/power")) {
				onPower()
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { _ = f.Close() })
		<-exited
	}
}

func resolveGenlMulticastGroup(fd int, familyName, groupName string) (uint32, bool) {
	nameBytes := append([]byte(familyName), 0)
	attrLen := 4 + len(nameBytes)
	paddedAttrLen := (attrLen + 3) &^ 3
	msgLen := 16 + 4 + paddedAttrLen

	req := make([]byte, msgLen)
	binary.LittleEndian.PutUint32(req[0:4], uint32(msgLen)) //nolint:gosec // G115: small fixed message length
	binary.LittleEndian.PutUint16(req[4:6], genlIDCtrl)
	binary.LittleEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(req[8:12], 1)
	req[16] = ctrlCmdGetFamily
	req[17] = 1
	binary.LittleEndian.PutUint16(req[20:22], uint16(attrLen)) //nolint:gosec // G115: small family name attr
	binary.LittleEndian.PutUint16(req[22:24], ctrlAttrFamilyName)
	copy(req[24:], nameBytes)

	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, false
	}
	resp := make([]byte, 8192)
	n, _, err := unix.Recvfrom(fd, resp, 0)
	if err != nil || n < 20 {
		return 0, false
	}
	// Walk top-level attributes starting after nlmsghdr (16) + genlmsghdr (4).
	for off := 20; off+4 <= n; {
		al := int(binary.LittleEndian.Uint16(resp[off : off+2]))
		at := binary.LittleEndian.Uint16(resp[off+2:off+4]) & 0x3fff
		if al < 4 || off+al > n {
			break
		}
		if at == ctrlAttrMcastGrps {
			if id, ok := findMcastGroupID(resp[off+4:off+al], groupName); ok {
				return id, true
			}
		}
		off += (al + 3) &^ 3
	}
	return 0, false
}

func findMcastGroupID(data []byte, wantName string) (uint32, bool) {
	for off := 0; off+4 <= len(data); {
		el := int(binary.LittleEndian.Uint16(data[off : off+2]))
		if el < 4 || off+el > len(data) {
			break
		}
		entry := data[off+4 : off+el]
		var name string
		var id uint32
		var hasID bool
		for sub := 0; sub+4 <= len(entry); {
			sl := int(binary.LittleEndian.Uint16(entry[sub : sub+2]))
			st := binary.LittleEndian.Uint16(entry[sub+2:sub+4]) & 0x3fff
			if sl < 4 || sub+sl > len(entry) {
				break
			}
			val := entry[sub+4 : sub+sl]
			switch st {
			case ctrlAttrMcastName:
				name = string(bytes.TrimRight(val, "\x00"))
			case ctrlAttrMcastID:
				if len(val) >= 4 {
					id = binary.LittleEndian.Uint32(val[:4])
					hasID = true
				}
			}
			sub += (sl + 3) &^ 3
		}
		if hasID && (name == wantName || wantName == "") {
			return id, true
		}
		off += (el + 3) &^ 3
	}
	return 0, false
}

// watchInputPowerButton watches /dev/input/event* for EV_KEY/KEY_POWER on
// kernels built with CONFIG_INPUT_EVDEV=y.
func watchInputPowerButton(onPower func()) func() {
	return watchInputPowerButtonGlob("/dev/input/event*", onPower)
}

func watchInputPowerButtonGlob(pattern string, onPower func()) func() {
	matches, _ := filepath.Glob(pattern)
	files := make([]*os.File, 0, len(matches))
	for _, path := range matches {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		files = append(files, os.NewFile(uintptr(fd), path))
	}
	return watchInputPowerFiles(files, onPower)
}

func watchInputPowerFiles(files []*os.File, onPower func()) func() {
	var wg sync.WaitGroup
	for _, f := range files {
		wg.Add(1)
		go func(evFile *os.File) {
			defer wg.Done()
			var buf [inputEventBytes]byte
			for {
				if _, err := io.ReadFull(evFile, buf[:]); err != nil {
					return
				}
				evType := binary.LittleEndian.Uint16(buf[16:18])
				evCode := binary.LittleEndian.Uint16(buf[18:20])
				evVal := int32(binary.LittleEndian.Uint32(buf[20:24])) //nolint:gosec // G115: Linux input_event value is signed int32
				if evType == evKeyType && evCode == keyPowerCode && evVal == 1 {
					onPower()
					return
				}
			}
		}(f)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, f := range files {
				_ = f.Close()
			}
		})
		wg.Wait()
	}
}
