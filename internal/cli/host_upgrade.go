package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

type hostUpgradeResult struct {
	Host         string                     `json:"host"`
	Helper       string                     `json:"helper"`
	Outcome      string                     `json:"outcome"`
	RuntimeLabel string                     `json:"runtime_label,omitempty"`
	Runtime      []api.RuntimeInstalledFile `json:"runtime,omitempty"`
}

func hostUpgradeCmd() *cobra.Command {
	var asJSON bool
	var imagesMode string
	cmd := &cobra.Command{
		Use:   "upgrade <host>",
		Short: "Install or update this client's helper and runtime files on a host",
		Long: "Checks the helper on a host without starting the bridge first, and installs or\n" +
			"reinstalls this client's matching helper when it is missing or its SHA-256 digest\n" +
			"does not match. Newer helpers from other clients stay, and running sessions keep\n" +
			"their own process. It also verifies the client's pinned sandbox runtime files in\n" +
			"the host's artefact store and installs or repairs any that are missing or altered.",
		Example: "  " + brand.Name + " host upgrade my-vps\n  " + brand.Name + " host upgrade my-vps --images laptop\n  " + brand.Name + " host upgrade my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if imagesMode != "" {
				parsed, err := api.ParseImagesFetch(imagesMode)
				if err != nil {
					return &client.UserError{Msg: fmt.Sprintf("--images: %v", err), Hint: "Pass auto, host or laptop.", Code: "bad_value", Kind: client.KindUsage}
				}
				imagesMode = parsed
			}
			return runHostUpgrade(cmd.Context(), cmd, args[0], imagesMode, asJSON)
		},
	}
	addImages(cmd, &imagesMode, "how runtime files reach the host: auto, host or laptop")
	addJSON(cmd, &asJSON)
	return cmd
}

func runHostUpgrade(ctx context.Context, cmd *cobra.Command, name, imagesMode string, asJSON bool) error {
	h, err := client.FindHost(name)
	if err != nil {
		return err
	}
	interactive := !inputOff(cmd)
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
	ver := client.HelperVersion()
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
	if !p.Installed || hasRuntime {
		rtRes, err = verifyAndEnsureHostRuntime(ctx, h, s, p.Arch, manifest, imagesMode, hasRuntime, interactive, asJSON)
		if err != nil {
			return err
		}
	}

	printHostUpgradeOutcome(cmd, h.Name, ver, outcome, rtRes)
	if asJSON {
		out := hostUpgradeResult{
			Host:    h.Name,
			Helper:  ver,
			Outcome: outcome,
		}
		if len(rtRes.Installed) > 0 {
			out.RuntimeLabel = rtRes.Runtime
			out.Runtime = rtRes.Installed
		}
		return printJSON(out)
	}
	return nil
}

func verifyAndEnsureHostRuntime(
	ctx context.Context,
	h client.Host,
	s client.Transport,
	arch string,
	manifest api.RuntimeManifest,
	imagesMode string,
	hasRuntime, interactive, asJSON bool,
) (client.EnsureRuntimeResult, error) {
	// Verify the installed helper starts cleanly and passes the digest check,
	// and install or repair any runtime files named by the release manifest.
	dctx, cancel := context.WithTimeout(client.WithoutInstall(ctx), 60*time.Second)
	conn, err := client.Dial(dctx, h, interactive)
	cancel()
	if err != nil {
		return client.EnsureRuntimeResult{}, err
	}
	defer conn.Close()
	if !hasRuntime || !conn.HasFeature("runtime") {
		return client.EnsureRuntimeResult{}, nil
	}
	var progressOut io.Writer
	if !asJSON {
		progressOut = os.Stderr
	}
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer rcancel()
	return client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
		Mode:        imagesMode,
		Manifest:    manifest,
		Arch:        arch,
		Transport:   s,
		Interactive: interactive,
		Out:         progressOut,
	})
}

func printHostUpgradeOutcome(cmd *cobra.Command, hostName, ver, outcome string, rtRes client.EnsureRuntimeResult) {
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
}
