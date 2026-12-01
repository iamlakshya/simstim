package client

import (
	"context"

	"github.com/iamlakshya/simstim/internal/api"
)

// Port is a TCP port a session listens on.
type Port = api.Port

// Ports lists the TCP ports a session's processes listen on.
func (c *Conn) Ports(ctx context.Context, id string) ([]Port, error) {
	var out []Port
	err := c.Call(ctx, api.OpPorts, api.PortsArgs{ID: id}, &out)
	return out, err
}

// PortGrantResult is the supervisor's answer to GrantPort.
type PortGrantResult = api.PortGrantResult

// GrantPort asks a walled session's supervisor to expose guest port on a
// private host Unix socket for ssh -L forwarding (spec 7.4).
func (c *Conn) GrantPort(ctx context.Context, id string, port int) (PortGrantResult, error) {
	var out PortGrantResult
	err := c.Call(ctx, api.OpPortGrant, api.PortGrantArgs{ID: id, Port: port}, &out)
	return out, err
}

// RevokePort closes and removes a walled session's forwarded port Unix socket.
func (c *Conn) RevokePort(ctx context.Context, id string, port int) error {
	return c.Call(ctx, api.OpPortRevoke, api.PortGrantArgs{ID: id, Port: port}, nil)
}
