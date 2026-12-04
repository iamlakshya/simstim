package engine

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// pendingCopyInTimeout bounds the full pending copy-in resend (SFTP open,
// upload, close and ApplyCopyIn RPC) so a stalled host cannot hang attach.
const pendingCopyInTimeout = 2 * time.Minute

// CopyInApplier is the minimal host-connection contract needed to apply
// uploaded copy-in files to a restored session.
type CopyInApplier interface {
	ApplyCopyIn(ctx context.Context, args api.CopyApplyArgs) error
}

// ResendPendingCopies re-uploads configured copy_in files and laptop-saved
// per-session --copy specs on attach when a boot-time restore ran without a
// laptop connected (spec 17.3, question 102). It never reads local paths from
// the remote host's response (G10).
//
// When no matching laptop specs exist on this machine, it returns a non-empty
// warning string and nil error so callers can surface it without failing attach.
func (e *Engine) ResendPendingCopies(ctx context.Context, conn CopyInApplier, h client.Host, s *client.Session) (string, error) {
	if s == nil || !s.CopiesPending {
		return "", nil
	}
	rawSettings, err := e.store.LoadSettingsRawStrict()
	if err != nil {
		return "", err
	}
	settings, err := e.store.LoadSettingsStrict()
	if err != nil {
		return "", err
	}
	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return "", err
	}
	sb, err := mergeConfigPolicySandbox(rawSettings, h, s.Repo, s.Profile, nil, true, e.Now())
	if err != nil {
		return "", err
	}
	copyMax := sizes.CopyMax
	if sb.CopyMax != "" {
		copyMax, err = parsePolicyCopyMax(sb.CopyMax)
		if err != nil {
			return "", err
		}
	}
	laptopSpecs := slices.Clone(sb.CopyIn)
	saved, err := e.store.SavedCopyIn(h.Name, s.ID)
	if err != nil {
		return "", fmt.Errorf("read saved --copy specs for %s: %w", s.ID, err)
	}
	laptopSpecs = append(laptopSpecs, saved...)
	items, err := client.ParseCopyInSpecs(laptopSpecs, "")
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return fmt.Sprintf("Warning: %s on %s has pending laptop files from another machine; they were not re-sent.",
			client.CleanLine(s.Name), client.CleanLine(h.Name)), nil
	}
	if err := client.ValidateCopyIn(items, copyMax, client.DefaultCopyInMaxEntries); err != nil {
		return "", err
	}
	uctx, ucancel := context.WithTimeout(e.clientCtx(ctx), pendingCopyInTimeout)
	defer ucancel()
	sc, closer, err := client.OpenStageSFTP(uctx, h, s.ID)
	if err != nil {
		return "", err
	}
	stopUpload := context.AfterFunc(uctx, func() { _ = closer.Close() })
	copyFiles, err := client.UploadCopyIn(sc, items, copyMax, client.DefaultCopyInMaxEntries)
	stopUpload()
	closeErr := closer.Close()
	if err != nil {
		if uctx.Err() != nil {
			return "", uctx.Err()
		}
		return "", err
	}
	if closeErr != nil {
		if uctx.Err() != nil {
			return "", uctx.Err()
		}
		return "", fmt.Errorf("close staging SFTP connection: %w", closeErr)
	}
	if err := uctx.Err(); err != nil {
		return "", err
	}
	if err := conn.ApplyCopyIn(uctx, api.CopyApplyArgs{ID: s.ID, CopyFiles: copyFiles}); err != nil {
		return "", err
	}
	return "", nil
}
