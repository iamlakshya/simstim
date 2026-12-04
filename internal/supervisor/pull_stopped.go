package supervisor

import (
	"context"
	"io"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func pullFromStoppedSandboxLocked(primary, target *host.Manifest, req api.PullBundleArgs, out io.Writer, unlock func()) error {
	ss, perr := bootStoppedSandboxLocked(primary, "pull-sb-*", "pull from")
	if perr != nil {
		if unlock != nil {
			unlock()
		}
		return writePullBundleErr(out, perr)
	}
	ss.unlock = unlock
	defer ss.Close()

	ctx, cancel := context.WithTimeout(context.Background(), pullStreamTimeout)
	defer cancel()

	res, streamErr := streamBundleFromLink(ctx, ss.link, target, "", req, out)
	if aud, aerr := openAuditLog(paths.AuditLog(primary.ID)); aerr == nil {
		aud.Record(pullAuditEntry(target.ID, primary.Wall.Level, primary.Wall.Driver, "stopped-sandbox", res, streamErr))
		_ = aud.Close()
	}
	return streamErr
}
