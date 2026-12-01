package supervisor

import (
	"context"
	"fmt"
	"io"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func pullFromStoppedSandboxLocked(primary, target *host.Manifest, req api.PullBundleArgs, out io.Writer) error {
	ss, perr := bootStoppedSandboxLocked(primary, "pull-sb-*", "pull from")
	if perr != nil {
		return writePullBundleErr(out, perr)
	}
	defer ss.Close()

	ctx, cancel := context.WithTimeout(context.Background(), pullStreamTimeout)
	defer cancel()

	head, size, empty, streamErr := streamBundleFromLink(ctx, ss.link, target, req, out)
	if aud, aerr := openAuditLog(paths.AuditLog(primary.ID)); aerr == nil {
		detail := fmt.Sprintf("stopped-sandbox empty=%t size=%d", empty, size)
		if head != "" {
			detail += " head=" + head[:min(len(head), 12)]
		}
		aud.Record(AuditEntry{
			Event:   "pull",
			Session: target.ID,
			Wall:    primary.Wall.Level,
			Driver:  primary.Wall.Driver,
			Detail:  detail,
		})
		_ = aud.Close()
	}
	return streamErr
}
