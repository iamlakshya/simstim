// Package stdiopoll promotes Unix pipe and socket *os.File streams to pollable
// netpoller duplicates without closing process stdio descriptors.
package stdiopoll

import "os"

// IsProcessStdio reports whether v is one of the process standard streams
// (os.Stdin, os.Stdout or os.Stderr). Library code must never close process
// stdio descriptors when tearing down a transport over them.
func IsProcessStdio(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	return f == os.Stdin || f == os.Stdout || f == os.Stderr
}
