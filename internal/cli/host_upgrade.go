package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// syncFeedFunc downloads and installs the OSV malicious-package feed onto a
// host. Tests may override it to exercise host upgrade --feed offline.
var syncFeedFunc = client.SyncFeed

func hostUpgradeCmd() *cobra.Command {
	var asJSON bool
	var withFeed bool
	var imagesMode string
	cmd := &cobra.Command{
		Use:   "upgrade <host>",
		Short: "Install or update this client's helper and runtime files on a host",
		Long: "Checks the helper on a host without starting the bridge first, and installs or\n" +
			"reinstalls this client's matching helper when it is missing or its SHA-256 digest\n" +
			"does not match. Newer helpers from other clients stay, and running sessions keep\n" +
			"their own process. It also verifies the client's pinned sandbox runtime files in\n" +
			"the host's artefact store and installs or repairs any that are missing or altered.\n" +
			"With --feed, it also downloads the latest OSV malicious-package feed on this\n" +
			"laptop and copies it to the host.",
		Example: "  " + brand.Name + " host upgrade my-vps\n  " + brand.Name + " host upgrade my-vps --feed\n  " + brand.Name + " host upgrade my-vps --images laptop\n  " + brand.Name + " host upgrade my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if imagesMode != "" {
				parsed, err := api.ParseImagesFetch(imagesMode)
				if err != nil {
					return &client.UserError{Msg: fmt.Sprintf("--images: %v", err), Hint: "Pass auto, host or laptop.", Code: "bad_value", Kind: client.KindUsage}
				}
				imagesMode = parsed
			}
			return runHostUpgrade(cmd.Context(), cmd, args[0], hostUpgradeOpts{
				imagesMode: imagesMode,
				withFeed:   withFeed,
				asJSON:     asJSON,
			})
		},
	}
	addImages(cmd, &imagesMode, "how runtime files reach the host: auto, host or laptop")
	cmd.Flags().BoolVar(&withFeed, "feed", false, "also download the malicious-package feed on this laptop and copy it to the host")
	addJSON(cmd, &asJSON)
	return cmd
}

type hostUpgradeOpts struct {
	imagesMode string
	withFeed   bool
	asJSON     bool
	quiet      bool
}

func runHostUpgrade(ctx context.Context, cmd *cobra.Command, name string, opts hostUpgradeOpts) error {
	h, err := client.StoreFromContext(ctx).FindHost(name)
	if err != nil {
		return err
	}
	interactive := !opts.quiet && !inputOff(cmd)
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	s, err := client.HostTransport(pctx, h, interactive)
	if err != nil {
		cancel()
		return err
	}
	p, err := client.Probe(pctx, s)
	cancel()
	if err != nil {
		return err
	}
	ver := client.StoreFromContext(ctx).HelperVersionContext(ctx)
	manifest := runtimeManifestFunc()
	hasRuntime := (p.OS == "" || p.OS == "linux") && len(manifest.ItemsForArch(p.Arch)) > 0

	outcome := "unchanged"
	if !p.Installed {
		outcome = "installed"
		if p.DigestMismatch {
			outcome = "reinstalled"
		}
		ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = client.InstallNoPrune(ictx, s, p)
		cancel()
		if err != nil {
			return err
		}
	}

	var rtRes client.EnsureRuntimeResult
	var feedRes *api.FeedInstallResult
	if !p.Installed || hasRuntime || opts.withFeed {
		rtRes, feedRes, err = syncUpgradeArtifacts(ctx, h, s, p.Arch, manifest, opts.imagesMode, hasRuntime, opts.withFeed, interactive, opts.asJSON || opts.quiet)
		if err != nil {
			return err
		}
	}
	if opts.quiet {
		return nil
	}

	reportHostUpgrade(cmd, h.Name, ver, outcome, rtRes, feedRes)
	if opts.asJSON {
		return printJSONCmd(cmd, mapHostUpgrade(h.Name, ver, outcome, rtRes, feedRes))
	}
	return nil
}

func syncUpgradeArtifacts(
	ctx context.Context,
	h client.Host,
	s client.Transport,
	arch string,
	manifest api.RuntimeManifest,
	imagesMode string,
	hasRuntime, withFeed, interactive, asJSON bool,
) (client.EnsureRuntimeResult, *api.FeedInstallResult, error) {
	// Verify the installed helper starts cleanly and passes the digest check,
	// install or repair any runtime files named by the release manifest, and
	// install an updated malicious-package feed when asked.
	dctx, cancel := context.WithTimeout(client.WithoutInstall(ctx), 60*time.Second)
	conn, err := client.Dial(dctx, h, interactive)
	cancel()
	if err != nil {
		return client.EnsureRuntimeResult{}, nil, err
	}
	defer conn.Close()
	var progressOut io.Writer
	if !asJSON {
		progressOut = ioFrom(ctx).ErrOut
	}
	var rtRes client.EnsureRuntimeResult
	if hasRuntime && conn.HasFeature("runtime") {
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
		rtRes, err = client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
			Mode:        imagesMode,
			Manifest:    manifest,
			Arch:        arch,
			Transport:   s,
			Interactive: interactive,
			Out:         progressOut,
		})
		rcancel()
		if err != nil {
			return client.EnsureRuntimeResult{}, nil, err
		}
	}
	var feedRes *api.FeedInstallResult
	if withFeed {
		fctx, fcancel := context.WithTimeout(ctx, 10*time.Minute)
		res, ferr := syncFeedFunc(fctx, conn, client.SyncFeedOptions{
			Transport:   s,
			Interactive: interactive,
			Out:         progressOut,
		})
		fcancel()
		if ferr != nil {
			return client.EnsureRuntimeResult{}, nil, ferr
		}
		feedRes = &res
	}
	return rtRes, feedRes, nil
}

func reportHostUpgrade(cmd *cobra.Command, hostName, ver, outcome string, rtRes client.EnsureRuntimeResult, feedRes *api.FeedInstallResult) {
	switch outcome {
	case "unchanged":
		if n := len(rtRes.Installed); n == 1 {
			say(cmd, "%s has helper %s already; installed 1 runtime file.\n", hostName, ver)
		} else if n > 1 {
			say(cmd, "%s has helper %s already; installed %d runtime files.\n", hostName, ver, n)
		} else {
			say(cmd, "%s has helper %s already.\n", hostName, ver)
		}
	case "reinstalled":
		say(cmd, "Reinstalled helper %s on %s.\n", ver, hostName)
	default:
		say(cmd, "Installed helper %s on %s.\n", ver, hostName)
	}
	if feedRes != nil {
		say(cmd, "Updated malicious-package feed on %s (%d records).\n", hostName, feedRes.Count)
	}
}
