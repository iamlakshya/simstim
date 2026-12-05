package cli

import (
	"context"

	"github.com/iamlakshya/simstim/internal/client"
)

// resolveRemoteRepoOrigin is an optional test seam overriding engine's
// fail-closed `repo.info` lookup. Production starts leave this nil so
// internal/engine distinguishes non-repository directories from RPC errors.
var resolveRemoteRepoOrigin func(ctx context.Context, conn *client.Conn, dir string) string

func grantErrToUser(err error) error { return client.GrantErrToUser(err) }
