package client

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// UpgradeRuntimeOptions configures UpgradeRuntimeOnUse (isolation spec 14.11.2).
type UpgradeRuntimeOptions struct {
	Host          Host
	WallLevel     string // "microvm", "gvisor", or "" when CheckAll is true
	CheckAll      bool
	Arch          string
	Manifest      api.RuntimeManifest
	Out           io.Writer
	Quiet         bool
	Confirm       func(missing []api.RuntimeAsset) (bool, error)
	EnsureOptions EnsureRuntimeOptions
}

// UpgradeRuntimeResult summarises one on-use runtime check and optional upgrade.
type UpgradeRuntimeResult struct {
	Checked        bool
	Upgraded       bool
	MissingBefore  int
	Ensure         EnsureRuntimeResult
	AlreadyPresent int
}

type wallAssetSplit struct {
	neededMissing []api.RuntimeAsset
	neededPresent []api.RuntimeAsset
	otherPresent  []api.RuntimeAsset
	otherMissing  []api.RuntimeAsset
}

// UpgradeRuntimeOnUse ensures the host holds every runtime file that the
// client's release manifest names for opts.WallLevel (isolation spec 14.11.2).
//
// It checks only whether the host lacks a file named by the manifest; there is
// no minimum-version check and no expiry. On own/throwaway hosts it installs
// missing files immediately with one progress line. On shared hosts it asks
// first via opts.Confirm (failing with needs_answer when opts.Confirm is
// nil). Newer clients' files stay alongside old ones in artefacts/sha256/.
func UpgradeRuntimeOnUse(ctx context.Context, conn *Conn, opts UpgradeRuntimeOptions) (UpgradeRuntimeResult, error) {
	if conn == nil || !conn.HasFeature("runtime") {
		return UpgradeRuntimeResult{}, nil
	}
	if explicitStoreFromContext(ctx) == nil && conn.Store != nil {
		ctx = WithStore(ctx, conn.Store)
	}
	wallLevel := strings.ToLower(strings.TrimSpace(opts.WallLevel))
	if !opts.CheckAll && wallLevel != api.LevelMicroVM && wallLevel != api.LevelGVisor {
		return UpgradeRuntimeResult{}, nil
	}
	manifest := opts.Manifest
	if len(manifest.Items) == 0 && manifest.Runtime == "" {
		manifest = DefaultRuntimeManifest()
	}
	arch, err := resolveUpgradeArch(ctx, conn, opts)
	if err != nil {
		return UpgradeRuntimeResult{}, err
	}
	if arch == "" && manifestHasArchItems(manifest) {
		return UpgradeRuntimeResult{}, nil
	}
	archItems := manifest.ItemsForArch(arch)
	if len(archItems) == 0 {
		return UpgradeRuntimeResult{}, nil
	}
	normArch, err := normalizeRuntimeItems(archItems)
	if err != nil {
		return UpgradeRuntimeResult{}, err
	}
	status, split, err := classifyWallRuntimeAssets(ctx, conn, normArch, wallLevel, opts.CheckAll)
	if err != nil {
		return UpgradeRuntimeResult{}, err
	}
	if len(split.neededMissing) == 0 {
		if err := ensureFullLabelRecorded(ctx, conn, manifest, normArch, status, split); err != nil {
			return UpgradeRuntimeResult{}, err
		}
		return UpgradeRuntimeResult{
			Checked:        true,
			AlreadyPresent: len(split.neededPresent),
		}, nil
	}

	hostName := opts.Host.Name
	if hostName == "" {
		hostName = conn.Host.Name
	}
	if err := checkDrainingBeforeUpgrade(ctx, conn, hostName); err != nil {
		return UpgradeRuntimeResult{}, err
	}
	if err := confirmSharedRuntimeUpgrade(hostName, opts.Host, split.neededMissing, opts.Confirm); err != nil {
		return UpgradeRuntimeResult{}, err
	}

	if opts.Out != nil && !opts.Quiet {
		fmt.Fprintf(opts.Out, "Updating runtime on %s (%d file%s)…\n", hostName, len(split.neededMissing), pluralS(len(split.neededMissing)))
	}
	subManifest := buildUpgradeSubManifest(manifest, wallLevel, opts.CheckAll, split)
	eopts := opts.EnsureOptions
	eopts.Manifest = subManifest
	eopts.Arch = arch
	if eopts.Out == nil && !opts.Quiet {
		eopts.Out = opts.Out
	}
	var preverified *api.RuntimeStatusResult
	if !IsSharedHost(opts.Host) {
		preverified = &status
	}
	res, err := ensureRuntimeWithStatus(ctx, conn, eopts, preverified)
	if err != nil {
		return UpgradeRuntimeResult{}, err
	}
	return UpgradeRuntimeResult{
		Checked:        true,
		Upgraded:       len(res.Installed) > 0,
		MissingBefore:  len(split.neededMissing),
		Ensure:         res,
		AlreadyPresent: len(split.neededPresent),
	}, nil
}

func classifyWallRuntimeAssets(ctx context.Context, conn *Conn, normArch []api.RuntimeAsset, wallLevel string, all bool) (api.RuntimeStatusResult, wallAssetSplit, error) {
	digests := make([]string, 0, len(normArch))
	for _, it := range normArch {
		digests = append(digests, it.SHA256)
	}
	status, err := conn.RuntimeStatusVerified(ctx, digests)
	if err != nil {
		return api.RuntimeStatusResult{}, wallAssetSplit{}, err
	}
	var split wallAssetSplit
	for _, it := range normArch {
		present := false
		if sz, ok := status.Files[it.SHA256]; ok && sz == it.Size {
			present = true
		}
		needed := all || assetAppliesToWall(wallLevel, it.Kind)
		switch {
		case needed && present:
			split.neededPresent = append(split.neededPresent, it)
		case needed && !present:
			split.neededMissing = append(split.neededMissing, it)
		case !needed && present:
			split.otherPresent = append(split.otherPresent, it)
		default:
			split.otherMissing = append(split.otherMissing, it)
		}
	}
	return status, split, nil
}

func ensureFullLabelRecorded(ctx context.Context, conn *Conn, manifest api.RuntimeManifest, normArch []api.RuntimeAsset, status api.RuntimeStatusResult, split wallAssetSplit) error {
	if len(split.otherMissing) > 0 || manifest.Runtime == "" || slices.Contains(status.Runtimes, manifest.Runtime) {
		return nil
	}
	_, err := conn.RuntimeInstall(ctx, api.RuntimeInstallArgs{
		Release:    manifest.Release,
		Runtime:    manifest.Runtime,
		LabelItems: normArch,
	})
	return err
}

func buildUpgradeSubManifest(manifest api.RuntimeManifest, wallLevel string, all bool, split wallAssetSplit) api.RuntimeManifest {
	sub := manifest
	needed := make([]api.RuntimeAsset, 0, len(split.neededPresent)+len(split.neededMissing)+len(split.otherPresent))
	needed = append(needed, split.neededPresent...)
	needed = append(needed, split.neededMissing...)
	if all || len(split.otherMissing) == 0 {
		// Every other wall's artefact from this manifest is already present on
		// the host, so include them in LabelItems and record the full label.
		needed = append(needed, split.otherPresent...)
		sub.Items = needed
		return sub
	}
	// Only this wall's files will be present on the host, so record a
	// wall-scoped label instead of prematurely claiming the full runtime label.
	sub.Runtime = wallScopedRuntimeLabel(manifest.Runtime, wallLevel)
	sub.Items = needed
	return sub
}

func wallScopedRuntimeLabel(base, wallLevel string) string {
	base = strings.TrimSpace(base)
	wallLevel = strings.TrimSpace(wallLevel)
	if base == "" || wallLevel == "" {
		return base
	}
	suffix := "-" + wallLevel
	if len(base)+len(suffix) <= 64 {
		cand := base + suffix
		if api.ValidRuntimeLabel(cand) {
			return cand
		}
	}
	maxBase := max(64-len(suffix), 1)
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-.")
	}
	if cand := base + suffix; api.ValidRuntimeLabel(cand) {
		return cand
	}
	return wallLevel
}

// checkDrainingBeforeUpgrade avoids downloading missing runtime files when the
// host is already draining and will refuse the sandbox start immediately.
func checkDrainingBeforeUpgrade(ctx context.Context, conn *Conn, hostName string) error {
	if !conn.HasFeature(api.FeatureFacts) {
		return nil
	}
	fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	facts, err := conn.Facts(fctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	if strings.TrimSpace(facts.Draining) == "" {
		return nil
	}
	reason := CleanLine(facts.Draining)
	if reason == "purge" {
		return &UserError{
			Msg:  hostName + " is being purged, so it takes no new sessions",
			Hint: "Wait for the purge to finish.",
			Code: "draining",
			Kind: KindRefused,
		}
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s is draining (%s), so it takes no new sandboxes", hostName, reason),
		Hint: brand.Name + " host set " + ShellWord(hostName) + " drain=off",
		Code: "draining",
		Kind: KindRefused,
	}
}

func resolveUpgradeArch(ctx context.Context, conn *Conn, opts UpgradeRuntimeOptions) (string, error) {
	if arch := strings.TrimSpace(opts.Arch); arch != "" {
		return arch, nil
	}
	if opts.Host.Prepared != nil {
		if arch := strings.TrimSpace(opts.Host.Prepared.Arch); arch != "" {
			return arch, nil
		}
	}
	if opts.EnsureOptions.Probe != nil {
		if arch := strings.TrimSpace(opts.EnsureOptions.Probe.Arch); arch != "" {
			return arch, nil
		}
	}
	d, err := conn.Doctor(ctx)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(d.Arch), nil
}

func manifestHasArchItems(m api.RuntimeManifest) bool {
	for _, it := range m.Items {
		if strings.TrimSpace(it.Arch) != "" {
			return true
		}
	}
	return false
}

func confirmSharedRuntimeUpgrade(hostName string, h Host, missing []api.RuntimeAsset, confirm func([]api.RuntimeAsset) (bool, error)) error {
	if !IsSharedHost(h) {
		return nil
	}
	if confirm == nil {
		return &UserError{
			Msg:  fmt.Sprintf("%s is a shared host and needs %d runtime file%s", hostName, len(missing), pluralS(len(missing))),
			Hint: brand.Name + " host upgrade " + ShellQuote(hostName),
			Code: "needs_answer",
			Kind: KindNeedsAnswer,
		}
	}
	ok, err := confirm(missing)
	if err != nil {
		return err
	}
	if !ok {
		return &UserError{
			Msg:  fmt.Sprintf("cancelled; runtime files on %s were not updated", hostName),
			Hint: brand.Name + " host upgrade " + ShellQuote(hostName),
			Code: "cancelled",
			Kind: KindCancelled,
		}
	}
	return nil
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
