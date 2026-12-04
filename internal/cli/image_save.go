package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/schema"
)

const (
	cliImageSaveTimeout = 15 * time.Minute
	cliImageKeepTimeout = 2 * time.Minute
	cliImageDropTimeout = 30 * time.Second
)

func imageSaveCmd() *cobra.Command {
	var allowFlagged, replace, asJSON bool
	cmd := &cobra.Command{
		Use:   "save <host>/<session> <ref>",
		Short: "Save a running microvm sandbox as a host-local image",
		Long: "Turns a running microvm sandbox's root filesystem and changes into a verified ext4 image\n" +
			"stored on the same host, and pins it in images.lock for that host only. Workspace folders,\n" +
			"temporary directories, agent state and login files, caches, decoys and private home folders\n" +
			"never enter the image, and every file is scanned for session secrets, sentinels and decoys.\n" +
			"Flagged startup, PATH, git, service or setuid changes require confirmation or --allow-flagged.",
		Example: "  " + brand.Name + " image save my-vps/auth-fix devtools\n" +
			"  " + brand.Name + " image save my-vps/auth-fix devtools --allow-flagged\n" +
			"  " + brand.Name + " image save my-vps/auth-fix devtools --replace --json",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := strings.TrimSpace(args[1])
			if err := image.ValidateSaveRef(ref); err != nil {
				return mapSaveRefError(err)
			}
			a, err := resolveAddress(cmd, args[0], false)
			if err != nil {
				return err
			}
			return a.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
				return runImageSave(ctx, cmd, f, ref, allowFlagged, replace, asJSON)
			})
		},
	}
	cmd.Flags().BoolVar(&allowFlagged, "allow-flagged", false, "save the image even when changes touch flagged startup, PATH or setuid paths")
	cmd.Flags().BoolVar(&replace, "replace", false, "replace an existing saved image with the same name on this host")
	addJSON(cmd, &asJSON)
	return cmd
}

func runImageSave(ctx context.Context, cmd *cobra.Command, f found, ref string, allowFlagged, replace, asJSON bool) error {
	st := client.StoreFromContext(ctx)
	hostName := f.host.Name
	sessName := nameOf(*f.s)

	if err := st.CheckSavedImageRef(ref, hostName, replace); err != nil {
		return err
	}
	if err := checkSessionReadyForImageSave(hostName, *f.s); err != nil {
		return err
	}

	settings, err := st.LoadSettingsStrict()
	if err != nil {
		return err
	}
	secretsRaw := fetchPullReviewSecrets(ctx, settings, f.s)
	defer clear(secretsRaw)
	secrets := make(map[string]api.Secret, len(secretsRaw))
	for k, v := range secretsRaw {
		if k != "" && v != "" {
			secrets[k] = api.Secret(v)
		}
	}
	defer clear(secrets)

	saveCtx, saveCancel := context.WithTimeout(ctx, cliImageSaveTimeout)
	stage, err := f.conn.SaveImage(saveCtx, api.ImageSaveArgs{
		ID:      f.s.ID,
		Ref:     ref,
		Secrets: secrets,
	})
	saveCancel()
	if err != nil {
		return enrichImageSaveError(err, hostName, sessName)
	}
	kept := false
	defer func() {
		if !kept {
			dropStagedImage(ctx, cmd, f.conn, hostName, f.s.ID, stage.SaveID)
		}
	}()

	if !asJSON {
		printImageSaveReview(cmd, stage)
	}

	if len(stage.Flagged) > 0 && !allowFlagged {
		approved := false
		p := prompts(cmd)
		if !asJSON && p.on {
			ok, perr := p.yesNo(ctx, "Save this image with these flagged changes?", false)
			if perr != nil {
				return perr
			}
			approved = ok
		}
		if !approved {
			return &client.UserError{
				Code: image.CodeFlagged,
				Msg:  "the changes add files that run code at login or at start: " + formatFlaggedPaths(stage.Flagged),
				Hint: fmt.Sprintf("Read them with `%s shell %s/%s`, then add `--allow-flagged`.", brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName)),
				Kind: client.KindRefused,
			}
		}
	}

	keepCtx, keepCancel := context.WithTimeout(ctx, cliImageKeepTimeout)
	rec, err := f.conn.KeepSavedImage(keepCtx, f.s.ID, stage.SaveID)
	keepCancel()
	if err != nil {
		return enrichImageSaveError(err, hostName, sessName)
	}
	kept = true
	if err := st.PinSavedImage(ref, hostName, rec, replace); err != nil {
		return err
	}

	if asJSON {
		return printJSONCmd(cmd, mapImageSaveResult(hostName, f.s.ID, rec, stage))
	}
	say(cmd, "Saved %s on %s (%s, %s, root %s, made on %s).\n",
		client.CleanLine(rec.Ref), hostName, shortDigestCol(rec.PlatformDigest),
		formatImageSize(rec.Size), shortDigestCol(rec.RootHash), hostName)
	say(cmd, "Next: %s new %s --image %s\n", brand.Name, client.ShellQuote(hostName), client.ShellQuote(rec.Ref))
	return nil
}

func checkSessionReadyForImageSave(hostName string, s client.Session) error {
	sessName := nameOf(s)
	if s.Wall == nil || s.Wall.Level != api.LevelMicroVM {
		level := api.LevelNone
		if s.Wall != nil && s.Wall.Level != "" {
			level = s.Wall.Level
		}
		return &client.UserError{
			Code: image.CodeWall,
			Msg:  fmt.Sprintf("image save needs a microvm sandbox, and %s runs at %s", client.CleanLine(sessName), client.CleanLine(level)),
			Hint: fmt.Sprintf("Start a microvm session with %s new %s --wall microvm, set it up there, then save.", brand.Name, client.ShellQuote(hostName)),
			Kind: client.KindFailed,
		}
	}
	if !s.Alive || client.Ended(s) {
		return &client.UserError{
			Code: "sandbox_stopped",
			Msg:  client.CleanLine(sessName) + " is stopped; start it before saving an image",
			Hint: fmt.Sprintf("%s resume %s/%s", brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName)),
			Kind: client.KindFailed,
		}
	}
	return nil
}

func dropStagedImage(ctx context.Context, cmd *cobra.Command, conn *client.Conn, hostName, sessionID, saveID string) {
	dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cliImageDropTimeout)
	defer cancel()
	if err := conn.DropSavedImage(dropCtx, sessionID, saveID); err != nil {
		note(cmd, "image_drop_failed", fmt.Sprintf("could not discard staged image %s on %s: %s",
			client.CleanLine(saveID), shown(hostName), client.CleanLine(err.Error())))
	}
}

func printImageSaveReview(cmd *cobra.Command, stage api.ImageSaveResult) {
	errPrintf(cmd, "Staged %s (%s).\n", client.CleanLine(stage.Ref), formatImageSize(stage.Size))
	if len(stage.Skipped) > 0 {
		total := len(stage.Skipped)
		errPrintf(cmd, "Left out %d path(s):\n", total)
		limit := min(total, 10)
		for _, sk := range stage.Skipped[:limit] {
			errPrintf(cmd, "  - %s (%s)\n", client.CleanLine(sk.Path), client.CleanLine(sk.Reason))
		}
		if total > limit {
			errPrintf(cmd, "  ... and %d more\n", total-limit)
		}
	}
	if len(stage.Flagged) > 0 {
		errPrintf(cmd, "Flagged %d path(s):\n", len(stage.Flagged))
		for _, fl := range stage.Flagged {
			errPrintf(cmd, "  ! %s (%s)\n", client.CleanLine(fl.Path), client.CleanLine(fl.Reason))
		}
	}
}

func formatFlaggedPaths(flagged []api.ImageSaveFlagged) string {
	limit := min(len(flagged), 5)
	parts := make([]string, 0, limit+1)
	for _, fl := range flagged[:limit] {
		parts = append(parts, client.CleanLine(fl.Path))
	}
	if len(flagged) > limit {
		parts = append(parts, fmt.Sprintf("and %d more", len(flagged)-limit))
	}
	return strings.Join(parts, ", ")
}

func mapSaveRefError(err error) error {
	if ie, ok := image.AsError(err); ok {
		return &client.UserError{
			Code: ie.Code,
			Msg:  ie.Message,
			Hint: ie.Hint,
			Kind: client.KindUsage,
		}
	}
	return err
}

func enrichImageSaveError(err error, hostName, sessName string) error {
	var ue *client.UserError
	if !errors.As(err, &ue) {
		return err
	}
	cp := *ue
	switch cp.Code {
	case image.CodeSecret:
		cp.Hint = fmt.Sprintf("Remove it with `%s shell %s/%s`, then save again.", brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName))
		cp.Kind = client.KindRefused
	case image.CodeWall:
		cp.Hint = fmt.Sprintf("Start a microvm session with %s new %s --wall microvm, set it up there, then save.", brand.Name, client.ShellQuote(hostName))
	case image.CodeNoRoom:
		if strings.Contains(cp.Hint, "<host>") {
			cp.Hint = strings.ReplaceAll(cp.Hint, "<host>", client.ShellQuote(hostName))
		}
	case "sandbox_stopped":
		if strings.Contains(cp.Msg, "during the save") {
			cp.Hint = fmt.Sprintf("Check why with `%s show %s/%s`, restart it with `%s resume %s/%s`, then save again.",
				brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName),
				brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName))
		} else {
			cp.Hint = fmt.Sprintf("%s resume %s/%s", brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName))
		}
	default:
		if strings.Contains(cp.Msg, "proto: read a frame: EOF") ||
			strings.Contains(cp.Msg, "proto: read a frame: unexpected EOF") ||
			strings.Contains(cp.Msg, "holder did not answer") {
			cp.Code = "sandbox_stopped"
			cp.Msg = "the session stopped during the save"
			cp.Hint = fmt.Sprintf("Check why with `%s show %s/%s`, restart it with `%s resume %s/%s`, then save again.",
				brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName),
				brand.Name, client.ShellQuote(hostName), client.ShellQuote(sessName))
		}
	}
	return &cp
}

func mapImageSaveResult(hostName, sessionID string, rec api.ImageRecord, stage api.ImageSaveResult) schema.ImageSaveResult {
	flagged := make([]schema.ImageSaveFlagged, len(stage.Flagged))
	for i, fl := range stage.Flagged {
		flagged[i] = schema.ImageSaveFlagged{
			Path:     fl.Path,
			Category: fl.Category,
			Reason:   fl.Reason,
		}
	}
	skipped := make([]schema.ImageSaveSkipped, len(stage.Skipped))
	for i, sk := range stage.Skipped {
		skipped[i] = schema.ImageSaveSkipped{
			Path:   sk.Path,
			Reason: sk.Reason,
		}
	}
	return schema.ImageSaveResult{
		V:              schema.Version,
		Ref:            rec.Ref,
		Host:           hostName,
		Session:        sessionID,
		Digest:         rec.Digest,
		PlatformDigest: rec.PlatformDigest,
		Arch:           rec.Arch,
		RootHash:       rec.RootHash,
		DataBlocks:     rec.DataBlocks,
		Size:           rec.Size,
		Flagged:        flagged,
		Skipped:        skipped,
	}
}
