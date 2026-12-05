package engine

import (
	"context"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// SessionConn is the minimal host-connection contract needed to create a
// session (decision 0066). Both *client.Conn and launcher/test connections
// satisfy it directly.
type SessionConn interface {
	NewSession(ctx context.Context, a client.NewArgs) (*client.Session, error)
	Close()
}

// RawClientConnProvider may be implemented by adapter wrappers around
// *client.Conn so the engine can resolve bridge capabilities when the wrapper
// does not implement the narrow consumer interfaces directly.
type RawClientConnProvider interface {
	RawClientConn() *client.Conn
}

type sessionLister interface {
	Sessions(context.Context) ([]client.Session, error)
}

type agentChecker interface {
	AgentChecks(context.Context) ([]api.AgentCheck, error)
}

type capWallProber interface {
	HasFeature(string) bool
	CapProbe(context.Context, string) (api.CapProbe, error)
}

type rpcCaller interface {
	Call(ctx context.Context, op string, args, out any) error
}

type sessionImagePreparer interface {
	PrepareSessionImage(ctx context.Context, settings client.Settings, ref string) (client.ImagePinResult, error)
}

type hostTrustMarker interface {
	MarkHostTrusted()
}

type deferredSessionStarter interface {
	HasFeature(string) bool
	RequireSSHKeysContext(ctx context.Context, a client.NewArgs) error
	Delete(ctx context.Context, id string) (client.DeleteResult, error)
	StartDeferred(ctx context.Context, a api.SessionStartArgs) (*client.Session, error)
}

// connCap resolves a narrow bridge capability interface from conn directly,
// falling back to RawClientConnProvider only when a wrapper does not implement
// the capability itself.
func connCap[T any](conn SessionConn) (T, bool) {
	var zero T
	if conn == nil {
		return zero, false
	}
	if v, ok := conn.(T); ok {
		return v, true
	}
	if p, ok := conn.(RawClientConnProvider); ok {
		if cc := p.RawClientConn(); cc != nil {
			if v, ok := any(cc).(T); ok {
				return v, true
			}
		}
	}
	return zero, false
}

func clientConnOf(conn SessionConn) *client.Conn {
	if conn == nil {
		return nil
	}
	if cc, ok := conn.(*client.Conn); ok {
		return cc
	}
	if p, ok := conn.(RawClientConnProvider); ok {
		return p.RawClientConn()
	}
	return nil
}

func requireSessionLister(conn SessionConn) (sessionLister, error) {
	if lister, ok := connCap[sessionLister](conn); ok {
		return lister, nil
	}
	return nil, &Error{
		Code:    "unsupported",
		Kind:    client.KindFailed,
		Message: "host connection does not support listing sessions",
		Try:     Try{Text: "Run against a live host helper connection."},
	}
}
