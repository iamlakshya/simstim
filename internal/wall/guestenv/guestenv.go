// Package guestenv holds shared guest identity, mount validation, mount
// ordering and synthetic /etc helpers for Linux container wall drivers.
package guestenv

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// Guest paths and identity inside every process and gVisor sandbox
// (isolation spec 7.1, 21.4).
const (
	GuestHome     = api.DefaultGuestHome
	GuestUID      = api.GuestAgentUID
	GuestGID      = api.GuestAgentGID
	GuestProxyURL = "http://127.0.0.1:3128"

	// MaxResolvConfBytes caps how much of the host /etc/resolv.conf is read
	// when forwarding DNS into a ShareNet sandbox.
	MaxResolvConfBytes = 64 << 10
)

// GuestHelperDir is the read-only folder holding the host helper and shadow
// terminal inside a container-style sandbox.
func GuestHelperDir() string { return "/opt/" + brand.Name + "/bin" }

// GuestRunDir is the private runtime folder inside a container-style sandbox.
func GuestRunDir() string { return "/run/" + brand.Name }

// EtcFile describes one synthetic read-only /etc entry mounted into the guest.
type EtcFile struct {
	Name string // base filename under /etc (for example "passwd")
	Dest string // full guest path (for example "/etc/passwd")
	Data []byte
}

// ReadFileBounded reads up to maxBytes from a regular file at path (following
// symlinks such as /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf)
// and rejects non-regular files or files exceeding maxBytes.
func ReadFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("read %s: exceeds %d-byte limit", path, maxBytes)
	}
	return b, nil
}

// SyntheticEtcFiles builds the minimal read-only /etc files shared by process
// and gVisor walls. When shareNet is true, readFile (defaulting to a bounded
// MaxResolvConfBytes regular-file read) supplies /etc/resolv.conf; if it
// returns non-empty bytes within MaxResolvConfBytes, those bytes are
// forwarded, otherwise DNS is disabled.
func SyntheticEtcFiles(guestHome string, shareNet bool, readFile func(string) ([]byte, error)) []EtcFile {
	if strings.TrimSpace(guestHome) == "" || strings.ContainsAny(guestHome, ":\r\n\x00") {
		guestHome = GuestHome
	}
	resolv := []byte("# Direct DNS is disabled in this sandbox; use the HTTP proxy.\n")
	if shareNet {
		if readFile == nil {
			readFile = func(p string) ([]byte, error) {
				return ReadFileBounded(p, MaxResolvConfBytes)
			}
		}
		if b, err := readFile("/etc/resolv.conf"); err == nil && len(b) > 0 && len(b) <= MaxResolvConfBytes {
			resolv = b
		}
	}
	uid := strconv.Itoa(GuestUID)
	gid := strconv.Itoa(GuestGID)
	return []EtcFile{
		{
			Name: "passwd",
			Dest: "/etc/passwd",
			Data: []byte("root:x:0:0:root:/root:/bin/sh\nagent:x:" + uid + ":" + gid + ":agent:" + guestHome + ":/bin/sh\n"),
		},
		{
			Name: "group",
			Dest: "/etc/group",
			Data: []byte("root:x:0:\nagent:x:" + gid + ":\n"),
		},
		{
			Name: "hosts",
			Dest: "/etc/hosts",
			Data: []byte("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n"),
		},
		{
			Name: "resolv.conf",
			Dest: "/etc/resolv.conf",
			Data: resolv,
		},
	}
}
