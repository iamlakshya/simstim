package api

import (
	"fmt"
	"strings"
)

// Auto port forwarding modes for `[sessions] forward_ports` (decision 0067).
const (
	ForwardPortsAttached = "attached"
	ForwardPortsOff      = "off"
)

// ParseForwardPortsMode validates `[sessions] forward_ports`.
// Empty defaults to ForwardPortsAttached.
func ParseForwardPortsMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", ForwardPortsAttached:
		return ForwardPortsAttached, nil
	case ForwardPortsOff:
		return ForwardPortsOff, nil
	default:
		return "", fmt.Errorf(`sessions.forward_ports must be "attached" or "off", not %q`, raw)
	}
}

// Port is a TCP port a session's processes listen on.
type Port struct {
	Port    int    `json:"port"`
	Address string `json:"address"`
	PID     int    `json:"pid"`
	Process string `json:"process,omitempty"`
	// Claimed is true when the port was reported by a guest inside a wall
	// (spec 7.4).
	Claimed bool `json:"claimed,omitempty"`
	// Granted is true when the supervisor currently exposes this port on a
	// private Unix socket on the host.
	Granted bool `json:"granted,omitempty"`
	// Socket is the host-side Unix socket path while Granted is true.
	Socket string `json:"socket,omitempty"`
}

// PortGrantArgs asks the host to grant or revoke forwarding for one port of a
// walled session ("port.grant" and "port.revoke"). Lease identifies one
// forwarding client so concurrent forwards share a port socket without one
// client's exit revoking another's grant.
type PortGrantArgs struct {
	ID    string `json:"id"`
	Port  int    `json:"port"`
	Lease string `json:"lease,omitempty"`
}

// PortGrantResult is the answer to "port.grant": the host-side Unix socket
// that ssh -L connects to for a walled session.
type PortGrantResult struct {
	Port           int    `json:"port"`
	Socket         string `json:"socket"`
	AlreadyGranted bool   `json:"already_granted,omitempty"`
	// Lease echoes the caller's lease identifier when the supervisor tracks
	// per-lease RPC ownership.
	Lease string `json:"lease,omitempty"`
	// FirstForward is true on the first port grant of a walled session's run,
	// so the client can display the browser localhost cookie notice once.
	FirstForward bool `json:"first_forward,omitempty"`
}

// PortRevokeResult is the answer to "port.revoke".
type PortRevokeResult struct {
	Port    int  `json:"port"`
	Revoked bool `json:"revoked"`
}
