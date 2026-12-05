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
	return c.GrantPortLease(ctx, id, port, "")
}

// GrantPortLease acquires a lease-scoped port grant for guest port on a walled
// session. Concurrent callers with distinct lease IDs share the host socket and
// release only their own lease on exit.
func (c *Conn) GrantPortLease(ctx context.Context, id string, port int, lease string) (PortGrantResult, error) {
	var out PortGrantResult
	err := c.Call(ctx, api.OpPortGrant, api.PortGrantArgs{ID: id, Port: port, Lease: lease}, &out)
	return out, err
}

// RevokePort closes and removes a walled session's forwarded port Unix socket.
func (c *Conn) RevokePort(ctx context.Context, id string, port int) error {
	return c.RevokePortLease(ctx, id, port, "")
}

// RevokePortLease releases one lease acquired by GrantPortLease. The supervisor
// closes the port socket only when no other RPC leases or policy grants remain.
func (c *Conn) RevokePortLease(ctx context.Context, id string, port int, lease string) error {
	return c.Call(ctx, api.OpPortRevoke, api.PortGrantArgs{ID: id, Port: port, Lease: lease}, nil)
}
