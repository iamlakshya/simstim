package lima

import (
	"fmt"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/client"
)

// maxSocketPath is macOS's UNIX_PATH_MAX (sizeof(sockaddr_un.sun_path) = 104,
// including the trailing NUL). Lima checks
// <LIMA_HOME>/<instance>/ssh.sock.1234567890123456 against this limit before
// creating an instance (16 random hex characters appended by OpenSSH).
const (
	maxSocketPath     = 104
	sshSockTemplate   = "ssh.sock.1234567890123456"
	shortLimaHomeHint = "Set LIMA_HOME to a shorter folder, such as ~/.lima, and try again."
)

// CheckSocketPath reports a UserError when Lima's OpenSSH ControlPath socket
// for inst would reach or exceed maxSocketPath bytes (macOS sun_path limit).
func CheckSocketPath(inst string) error {
	base := limaHome(&instance{})
	if abs, err := filepath.Abs(base); err == nil {
		base = abs
	}
	sock := filepath.Join(base, inst, sshSockTemplate)
	if len(sock) < maxSocketPath {
		return nil
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("Lima's SSH socket path %s is too long (%d characters; must be fewer than %d)", sock, len(sock), maxSocketPath),
		Hint: shortLimaHomeHint,
		Code: "lima_socket_path",
	}
}
