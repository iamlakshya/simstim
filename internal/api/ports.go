package api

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
// walled session ("port.grant" and "port.revoke").
type PortGrantArgs struct {
	ID   string `json:"id"`
	Port int    `json:"port"`
}

// PortGrantResult is the answer to "port.grant": the host-side Unix socket
// that ssh -L connects to for a walled session.
type PortGrantResult struct {
	Port           int    `json:"port"`
	Socket         string `json:"socket"`
	AlreadyGranted bool   `json:"already_granted,omitempty"`
	// FirstForward is true on the first port grant of a walled session's run,
	// so the client can display the browser localhost cookie notice once.
	FirstForward bool `json:"first_forward,omitempty"`
}

// PortRevokeResult is the answer to "port.revoke".
type PortRevokeResult struct {
	Port    int  `json:"port"`
	Revoked bool `json:"revoked"`
}
