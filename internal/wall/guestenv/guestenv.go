// Package guestenv holds shared guest identity, mount validation, mount
// ordering and synthetic /etc helpers for Linux container wall drivers.
package guestenv

import (
	"os"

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

// SyntheticEtcFiles builds the minimal read-only /etc files shared by process
// and gVisor walls. When shareNet is true and the host /etc/resolv.conf is
// readable and non-empty, its bytes are forwarded; otherwise DNS is disabled.
func SyntheticEtcFiles(guestHome string, shareNet bool) []EtcFile {
	if guestHome == "" {
		guestHome = GuestHome
	}
	resolv := []byte("# Direct DNS is disabled in this sandbox; use the HTTP proxy.\n")
	if shareNet {
		if b, err := os.ReadFile("/etc/resolv.conf"); err == nil && len(b) > 0 {
			resolv = b
		}
	}
	return []EtcFile{
		{
			Name: "passwd",
			Dest: "/etc/passwd",
			Data: []byte("root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:" + guestHome + ":/bin/sh\n"),
		},
		{
			Name: "group",
			Dest: "/etc/group",
			Data: []byte("root:x:0:\nagent:x:1000:\n"),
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
