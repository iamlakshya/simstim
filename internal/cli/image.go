package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
)

const (
	cliImageDialTimeout    = 60 * time.Second
	cliImageResolveTimeout = 2 * time.Minute
	cliImagePullTimeout    = 15 * time.Minute
)

func imageCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "image",
		Short: "List, pull, save and remove session images on a host",
		Example: "  " + brand.Name + " image ls my-vps\n" +
			"  " + brand.Name + " image pull default my-vps\n" +
			"  " + brand.Name + " image save my-vps/auth-fix devtools",
	}
	cmd.AddCommand(imageLsCmd(), imagePullCmd(), imageSaveCmd(), imageRmCmd())
	return cmd
}

func imageLsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "ls [<host>]",
		Short: "List the session images stored on a host",
		Example: "  " + brand.Name + " image ls my-vps\n" +
			"  " + brand.Name + " image ls my-vps --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hostName := ""
			if len(args) == 1 {
				hostName = args[0]
			}
			h, err := pickHostCmd(cmd, hostName)
			if err != nil {
				return err
			}
			st := storeOf(cmd)
			ctx, cancel := context.WithTimeout(cmd.Context(), cliImageDialTimeout)
			defer cancel()
			conn, err := client.Dial(ctx, h, inputOn(cmd))
			if err != nil {
				return err
			}
			defer conn.Close()
			list, err := conn.Images(ctx)
			if err != nil {
				return err
			}
			idx := loadSavedImageIndexNote(cmd, st)
			if asJSON {
				return printJSONCmd(cmd, mapImageRecordsForHostWithIndex(idx, list, h.Name))
			}
			if len(list) == 0 {
				say(cmd, "No images stored on %s.\n", h.Name)
				return nil
			}
			for _, img := range list {
				refLabel := client.CleanLine(img.Ref)
				if madeOn := imageMadeOnWithIndex(idx, img, h.Name); madeOn != "" {
					refLabel += "  (made on " + client.CleanLine(madeOn) + ")"
				}
				if err := outPrintf(cmd, "%-19s %-7s %8s  %s\n", shortDigestCol(img.PlatformDigest), client.CleanLine(img.Arch), formatImageSize(img.Size), refLabel); err != nil {
					return err
				}
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func imagePullCmd() *cobra.Command {
	var update, asJSON bool
	cmd := &cobra.Command{
		Use:   "pull <ref> <host>",
		Short: "Pin an OCI image and pull it onto a host",
		Long: "Resolves an OCI image reference on this computer, pins its digest in images.lock,\n" +
			"and asks the host to fetch and convert it into its content-addressed store.\n" +
			"Pass `default` to pull the pinned official buildpack-deps:trixie-scm image.",
		Example: "  " + brand.Name + " image pull default my-vps\n" +
			"  " + brand.Name + " image pull ghcr.io/acme/dev:1 my-vps",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st := storeOf(cmd)
			settings, err := st.LoadSettingsStrict()
			if err != nil {
				return err
			}
			ref, hostName := args[0], args[1]
			h, err := st.FindHost(hostName)
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			dctx, dcancel := context.WithTimeout(baseCtx, cliImageDialTimeout)
			conn, err := client.Dial(dctx, h, inputOn(cmd))
			if err != nil {
				dcancel()
				return err
			}
			defer conn.Close()

			info, err := conn.Doctor(dctx)
			dcancel()
			if err != nil {
				return err
			}
			rctx, rcancel := context.WithTimeout(baseCtx, cliImageResolveTimeout)
			pin, err := client.ResolveAndPinImageForHost(rctx, settings, ref, h.Name, info.Arch, update)
			rcancel()
			if err != nil {
				return err
			}
			if pin.NewlyPinned {
				say(cmd, "Pinned %s to %s.\n", pin.Ref, shortDigestCol(pin.Digest))
			} else if pin.PreviousDigest != "" {
				say(cmd, "Updated pin for %s: %s -> %s.\n", pin.Ref, shortDigestCol(pin.PreviousDigest), shortDigestCol(pin.Digest))
			}
			expectedRoot := expectedRootHash(pin, info.Arch)

			pctx, pcancel := context.WithTimeout(baseCtx, cliImagePullTimeout)
			rec, err := conn.PullImage(pctx, api.ImagePullArgs{
				Ref:              pin.Ref,
				Digest:           pin.Digest,
				Arch:             info.Arch,
				ExpectedRootHash: expectedRoot,
			})
			pcancel()
			if err != nil {
				return err
			}
			vctx, vcancel := context.WithTimeout(baseCtx, cliImageResolveTimeout)
			verifiedPlat, err := client.VerifyPulledImageRecord(vctx, pin, info.Arch, rec)
			vcancel()
			if err != nil {
				return err
			}
			pin.PlatformDigest = verifiedPlat
			verifiedRec := rec
			verifiedRec.PlatformDigest = verifiedPlat
			if info.Arch != "" {
				verifiedRec.Arch = info.Arch
			}
			if err := st.RecordImageConversion(pin, h.Name, verifiedRec); err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, mapImageRecordForHostWithIndex(loadSavedImageIndexNote(cmd, st), verifiedRec, ""))
			}
			say(cmd, "Stored %s on %s (%s, %s, root %s).\n",
				client.CleanLine(verifiedRec.Ref), h.Name, shortDigestCol(verifiedRec.PlatformDigest),
				formatImageSize(verifiedRec.Size), shortDigestCol(verifiedRec.RootHash))
			return nil
		},
	}
	cmd.Flags().BoolVar(&update, "update", false, "update images.lock when a tag moved to a new digest")
	addJSON(cmd, &asJSON)
	return cmd
}

func imageRmCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rm <digest> <host>",
		Short: "Remove a stored session image from a host",
		Long: "Removes a stored session image from a host by its full digest or an unambiguous\n" +
			"prefix. Refuses while any session still uses that image.\n\n" +
			"If images.lock records the image as saved on that host (host_id), its pin is\n" +
			"dropped from images.lock too. Pins for pulled OCI images and pins saved on\n" +
			"other hosts are left alone.",
		Example: "  " + brand.Name + " image rm sha256:ab12cd34 my-vps\n" +
			"  " + brand.Name + " image rm sha256:ab12cd34 my-vps --json",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st := storeOf(cmd)
			digest, hostName := args[0], args[1]
			h, err := st.FindHost(hostName)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), cliImageDialTimeout)
			defer cancel()
			conn, err := client.Dial(ctx, h, inputOn(cmd))
			if err != nil {
				return err
			}
			defer conn.Close()
			rec, err := conn.RemoveImage(ctx, digest)
			if err != nil {
				return err
			}
			dropped, err := st.UnpinSavedImage(h.Name, rec)
			if err != nil {
				return &client.UserError{
					Msg:  fmt.Sprintf("removed %s (%s) from %s, but could not update images.lock: %v", shortDigestCol(rec.PlatformDigest), client.CleanLine(rec.Ref), h.Name, err),
					Hint: "Drop the stale pin from " + st.ImagesLockPath() + ".",
					Code: "images_lock_failed",
					Kind: client.KindFailed,
				}
			}
			mapped := mapImageRecordForHostWithIndex(loadSavedImageIndexNote(cmd, st), rec, h.Name)
			if len(dropped) > 0 {
				mapped.Saved = true
				mapped.MadeOn = h.Name
				mapped.DroppedPins = dropped
			}
			if asJSON {
				return printJSONCmd(cmd, mapped)
			}
			if len(dropped) == 1 {
				say(cmd, "Removed %s (%s) from %s and dropped pin %s from images.lock.\n",
					shortDigestCol(rec.PlatformDigest), client.CleanLine(rec.Ref), h.Name, client.CleanLine(dropped[0]))
				return nil
			}
			if len(dropped) > 1 {
				clean := make([]string, len(dropped))
				for i, p := range dropped {
					clean[i] = client.CleanLine(p)
				}
				say(cmd, "Removed %s (%s) from %s and dropped pins %s from images.lock.\n",
					shortDigestCol(rec.PlatformDigest), client.CleanLine(rec.Ref), h.Name, strings.Join(clean, ", "))
				return nil
			}
			say(cmd, "Removed %s (%s) from %s.\n", shortDigestCol(rec.PlatformDigest), client.CleanLine(rec.Ref), h.Name)
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func loadSavedImageIndexNote(cmd *cobra.Command, st *client.Store) client.SavedImageIndex {
	idx, err := st.LoadSavedImageIndexStrict()
	if err != nil {
		note(cmd, "images_lock_failed", "Warning: could not read images.lock: "+describe(err, cmd).msg)
		return client.SavedImageIndex{}
	}
	return idx
}

func expectedRootHash(pin client.ImagePinResult, arch string) string {
	if pin.IsDefault {
		if dp, err := image.DefaultForArch(arch); err == nil {
			return dp.RootHash
		}
		return ""
	}
	if p, ok := pin.Entry.Platform(arch); ok {
		return p.RootHash
	}
	return ""
}

func shortDigestCol(d string) string {
	d = client.CleanLine(d)
	if len(d) > 19 {
		return d[:19]
	}
	return d
}

func formatImageSize(n int64) string {
	const (
		mib = 1 << 20
		gib = 1 << 30
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.1f GiB", float64(n)/gib)
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/mib)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
