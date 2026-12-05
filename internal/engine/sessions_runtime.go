package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func (e *Engine) upgradeRuntimeOnStart(
	ctx context.Context,
	conn *client.Conn,
	h client.Host,
	a client.NewArgs,
	interactive bool,
	manifestOverride func() api.RuntimeManifest,
	obs Observer,
) error {
	if a.In != "" || conn == nil || !conn.HasFeature("runtime") {
		return nil
	}
	wallLevel := strings.ToLower(strings.TrimSpace(a.Wall))
	if wallLevel != api.LevelMicroVM && wallLevel != api.LevelGVisor {
		return nil
	}
	manifest := e.getRuntimeManifest(manifestOverride)
	if len(manifest.Items) == 0 {
		return nil
	}
	var confirm func([]api.RuntimeAsset) (bool, error)
	if interactive {
		confirm = func(missing []api.RuntimeAsset) (bool, error) {
			suffix := "s"
			if len(missing) == 1 {
				suffix = ""
			}
			ans, err := SafeObserver(obs).Ask(ctx, Question{
				Prompt: MustPrompt(PromptIDUpgradeRuntime),
				Text:   fmt.Sprintf("Install %d updated runtime file%s on shared host %s?", len(missing), suffix, h.Name),
				Need:   fmt.Sprintf("a yes to install %d updated runtime file%s on shared host %s", len(missing), suffix, client.CleanLine(h.Name)),
				Target: h.Name,
				Detail: map[string]any{"host": h.Name, "missing_count": len(missing)},
			})
			if err != nil {
				return false, err
			}
			return ans.Confirmed, nil
		}
	}
	out := newStepLineWriter(obs, "session.runtime", true)
	defer out.Flush()
	uctx, cancel := context.WithTimeout(e.clientCtx(ctx), 5*time.Minute)
	defer cancel()
	_, err := client.UpgradeRuntimeOnUse(uctx, conn, client.UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: wallLevel,
		Manifest:  manifest,
		Out:       out,
		Quiet:     false,
		Confirm:   confirm,
		EnsureOptions: client.EnsureRuntimeOptions{
			Interactive: interactive,
		},
	})
	return err
}

func (e *Engine) ensureCandidateRuntime(
	ctx context.Context,
	conn *client.Conn,
	h client.Host,
	c client.Candidate,
	req StartSessionRequest,
	obs Observer,
) error {
	arch := ""
	if c.Facts != nil {
		arch = c.Facts.Arch
	}
	manifest := e.getRuntimeManifest(req.RuntimeManifest)
	if arch == "" || len(manifest.ItemsForArch(arch)) == 0 {
		return nil
	}
	rctx, rcancel := context.WithTimeout(e.clientCtx(ctx), 10*time.Minute)
	defer rcancel()
	t, err := client.HostTransport(rctx, h, false)
	if err != nil {
		return err
	}
	out := newStepLineWriter(obs, "session.runtime", false)
	defer out.Flush()
	_, err = client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
		Manifest:    manifest,
		Arch:        arch,
		Transport:   t,
		Interactive: req.Interactive,
		Out:         out,
	})
	return err
}
