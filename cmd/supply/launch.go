package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/client/helpers"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func runLaunchEnvelope(args []string) error {
	fs := flag.NewFlagSet("launch-envelope", flag.ContinueOnError)
	binary := fs.String("binary", "", "path to built static slot launcher binary")
	ver := fs.String("version", "", "semantic release version (e.g. 0.6.0)")
	arch := fs.String("arch", "", "target architecture: amd64 or arm64")
	outPath := fs.String("out", "", "output path for launch-<arch>.json")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("supply: parse launch-envelope flags: %w", err)
	}
	if strings.TrimSpace(*binary) == "" {
		return errors.New("supply: --binary is required. Try: pass --binary build/guest/<name>-launch-linux-amd64")
	}
	if strings.TrimSpace(*ver) == "" {
		return errors.New("supply: --version is required. Try: pass --version 0.6.0")
	}
	if *arch != "amd64" && *arch != "arm64" {
		return fmt.Errorf("supply: invalid --arch %q. Try: pass --arch amd64 or arm64", *arch)
	}
	env, raw, err := launch.BuildEnvelope(*binary, *ver, *arch)
	if err != nil {
		return err
	}
	dst := strings.TrimSpace(*outPath)
	if dst == "" {
		dst = filepath.Join(filepath.Dir(*binary), launch.EnvelopeAssetName(*arch))
	}
	clean := filepath.Clean(dst)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return fmt.Errorf("supply: create envelope directory: %w", err)
	}
	if err := os.WriteFile(clean, raw, 0o644); err != nil { //nolint:gosec // G306: release envelope is public metadata
		return fmt.Errorf("supply: write %s: %w", clean, err)
	}
	fmt.Printf("supply: wrote %s (role=%s version=%s arch=%s sha256=%s)\n",
		clean, env.Role, env.Version, env.Arch, env.SHA256[:16])
	return nil
}

func runVerifyLaunch(args []string) error {
	fs := flag.NewFlagSet("verify-launch", flag.ContinueOnError)
	envelopePath := fs.String("envelope", "", "path to launch-<arch>.json")
	sigPath := fs.String("sig", "", "path to launch-<arch>.json.sig")
	binaryPath := fs.String("binary", "", "optional path to static launcher binary to hash-check")
	signersPath := fs.String("signers", "", "optional allowed-signers file (defaults to embedded release signers)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("supply: parse verify-launch flags: %w. Try: go run ./cmd/supply verify-launch --envelope launch-amd64.json --sig launch-amd64.json.sig", err)
	}
	if strings.TrimSpace(*envelopePath) == "" || strings.TrimSpace(*sigPath) == "" {
		return errors.New("supply: --envelope and --sig are required. Try: pass --envelope launch-amd64.json --sig launch-amd64.json.sig")
	}
	meta, err := os.ReadFile(filepath.Clean(*envelopePath))
	if err != nil {
		return fmt.Errorf("supply: read envelope: %w. Try: check the --envelope path", err)
	}
	sig, err := os.ReadFile(filepath.Clean(*sigPath))
	if err != nil {
		return fmt.Errorf("supply: read signature: %w. Try: check the --sig path", err)
	}
	signers := helpers.ReleaseSigners
	if strings.TrimSpace(*signersPath) != "" {
		rawSigners, err := os.ReadFile(filepath.Clean(*signersPath))
		if err != nil {
			return fmt.Errorf("supply: read signers: %w. Try: check the --signers path", err)
		}
		signers = string(rawSigners)
	}
	if err := launch.VerifyEnvelopeSignature(meta, sig, signers, launch.Namespace()); err != nil {
		return err
	}
	env, err := launch.DecodeEnvelope(meta)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*binaryPath) != "" {
		sum, _, err := supply.FileDigest(*binaryPath)
		if err != nil {
			return fmt.Errorf("supply: read launcher binary: %w. Try: check the --binary path", err)
		}
		if !strings.EqualFold(sum, env.SHA256) {
			return fmt.Errorf("supply: binary %s sha256 %s does not match envelope %s. Try: rebuild the binary or regenerate launch-<arch>.json", *binaryPath, sum, env.SHA256)
		}
	}
	fmt.Printf("supply: verified %s (role=%s version=%s arch=%s namespace=%s)\n",
		*envelopePath, env.Role, env.Version, env.Arch, launch.Namespace())
	return nil
}
