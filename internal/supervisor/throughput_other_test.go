//go:build !unix

package supervisor

import "net"

func unixSocketPair() (net.Conn, net.Conn, bool) { return nil, nil, false }
