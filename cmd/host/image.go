package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

func runImage(args []string) error {
	if len(args) == 0 {
		return host.UserError("usage",
			fmt.Sprintf("usage: %s image <ls|pull|rm|agents> [args…]", brand.HostBinary),
			fmt.Sprintf("run %s image ls", brand.HostBinary))
	}
	switch args[0] {
	case "ls":
		return runImageLs(args[1:])
	case "pull":
		return runImagePull(args[1:])
	case "rm":
		return runImageRm(args[1:])
	case "agents":
		return runImageAgents(args[1:])
	default:
		return host.UserError("usage",
			fmt.Sprintf("unknown image subcommand %q (expected ls, pull, rm or agents)", args[0]),
			fmt.Sprintf("run %s image ls", brand.HostBinary))
	}
}

func runImageLs(args []string) error {
	asJSON := false
	for _, a := range args {
		if a == "--json" {
			asJSON = true
			continue
		}
		return host.UserError("usage",
			fmt.Sprintf("unexpected argument %q", a),
			fmt.Sprintf("run %s image ls [--json]", brand.HostBinary))
	}
	list, err := host.ListImages()
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(list)
	}
	for _, img := range list {
		fmt.Printf("%-19s %-7s %10d %s\n", shortImageDigest(img.PlatformDigest), img.Arch, img.Size, img.Ref)
	}
	return nil
}

func parseImagePullArgs(args []string) (api.ImagePullArgs, bool, error) {
	hint := fmt.Sprintf("run %s image pull <ref> [--digest sha256:…] [--arch amd64|arm64] [--json]", brand.HostBinary)
	var a api.ImagePullArgs
	var asJSON bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--digest":
			if i+1 >= len(args) {
				return a, false, host.UserError("usage", "flag --digest requires a value", hint)
			}
			i++
			a.Digest = args[i]
		case "--arch":
			if i+1 >= len(args) {
				return a, false, host.UserError("usage", "flag --arch requires a value", hint)
			}
			i++
			a.Arch = args[i]
		case "--expected-root-hash":
			if i+1 >= len(args) {
				return a, false, host.UserError("usage", "flag --expected-root-hash requires a value", hint)
			}
			i++
			a.ExpectedRootHash = args[i]
		case "--json":
			asJSON = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return a, false, host.UserError("usage", fmt.Sprintf("unknown flag %q", args[i]), hint)
			}
			if a.Ref != "" {
				return a, false, host.UserError("usage", fmt.Sprintf("unexpected argument %q", args[i]), hint)
			}
			a.Ref = args[i]
		}
	}
	if a.Ref == "" {
		return a, false, host.UserError("usage",
			fmt.Sprintf("usage: %s image pull <ref> [--digest sha256:…] [--arch amd64|arm64] [--json]", brand.HostBinary),
			hint)
	}
	return a, asJSON, nil
}

func runImagePull(args []string) error {
	a, asJSON, err := parseImagePullArgs(args)
	if err != nil {
		return err
	}
	rec, err := host.PullImage(context.Background(), a)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(rec)
	}
	fmt.Printf("%s %s root=%s blocks=%d size=%d\n", rec.PlatformDigest, rec.Arch, rec.RootHash, rec.DataBlocks, rec.Size)
	return nil
}

func parseImageRmArgs(args []string) (digest string, asJSON bool, err error) {
	hint := fmt.Sprintf("run %s image rm <digest> [--json]", brand.HostBinary)
	for _, a := range args {
		if a == "--json" {
			asJSON = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			return "", false, host.UserError("usage", fmt.Sprintf("unknown flag %q", a), hint)
		}
		if digest != "" {
			return "", false, host.UserError("usage", fmt.Sprintf("unexpected argument %q", a), hint)
		}
		digest = a
	}
	if digest == "" {
		return "", false, host.UserError("usage", fmt.Sprintf("usage: %s image rm <digest> [--json]", brand.HostBinary), hint)
	}
	return digest, asJSON, nil
}

func runImageRm(args []string) error {
	digest, asJSON, err := parseImageRmArgs(args)
	if err != nil {
		return err
	}
	rec, err := host.RemoveImage(digest)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(rec)
	}
	fmt.Printf("removed %s (%s)\n", rec.PlatformDigest, rec.Ref)
	return nil
}

func parseImageAgentsArgs(args []string) (ensure, asJSON bool, kinds []string, err error) {
	hint := fmt.Sprintf("run %s image agents [--ensure] [--agent <kind>] [--json]", brand.HostBinary)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--ensure":
			ensure = true
		case "--json":
			asJSON = true
		case "--agent":
			if i+1 >= len(args) {
				return false, false, nil, host.UserError("usage", "flag --agent requires a value", hint)
			}
			i++
			if args[i] == "" {
				return false, false, nil, host.UserError("usage", "flag --agent must not be empty", hint)
			}
			kinds = append(kinds, args[i])
		default:
			if strings.HasPrefix(args[i], "-") {
				return false, false, nil, host.UserError("usage", fmt.Sprintf("unknown flag %q", args[i]), hint)
			}
			return false, false, nil, host.UserError("usage", fmt.Sprintf("unexpected argument %q", args[i]), hint)
		}
	}
	return ensure, asJSON, kinds, nil
}

func runImageAgents(args []string) error {
	ensure, asJSON, kinds, err := parseImageAgentsArgs(args)
	if err != nil {
		return err
	}
	var rec api.AgentsDiskRecord
	if ensure {
		rec, _, err = host.EnsureAgentsDiskFor(context.Background(), kinds...)
	} else {
		rec, err = host.BuildAgentsDiskFor(context.Background(), kinds...)
	}
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(rec)
	}
	fmt.Printf("%s %d bytes (%s)\n", rec.Digest, rec.Size, strings.Join(rec.Agents, ", "))
	return nil
}

func shortImageDigest(d string) string {
	if len(d) > 19 {
		return d[:19]
	}
	return d
}
