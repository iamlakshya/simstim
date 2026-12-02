package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm/vminstall"
)

const maxSupplyDownloadBytes = 256 << 20 // 256 MiB cap for archives and source tarballs

var supplyHTTPClient = func() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func runFetchErofs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fetch-erofs", flag.ContinueOnError)
	lockPath := fs.String("lock", "guest/supply.lock", "path to guest/supply.lock")
	outDir := fs.String("out", "build/guest", "output directory")
	if help, err := parseSupplyFlags(fs, args); err != nil || help {
		return err
	}
	lock, err := supply.LoadLock(*lockPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("supply: create %s: %w", *outDir, err)
	}
	dst := filepath.Join(*outDir, fmt.Sprintf("erofs-utils-%s.tar.gz", lock.ErofsUtils.Version))
	if err := ensureVerifiedAsset(ctx, supplyHTTPClient(), lock.ErofsUtils.AssetPin(), dst, 0o444); err != nil {
		return err
	}
	fmt.Println(dst)
	return nil
}

func runFetchKernel(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fetch-kernel", flag.ContinueOnError)
	lockPath := fs.String("lock", "guest/supply.lock", "path to guest/supply.lock")
	archFlag := fs.String("arch", "all", "architecture: amd64, arm64 or all")
	outDir := fs.String("out", "build/guest", "output directory")
	checkScript := fs.String("check-config", "guest/kernel/check-config.sh", "path to check-config.sh (empty to skip)")
	mirrorSource := fs.Bool("mirror-source", false, "also download and verify linux-<version>.tar.xz")
	if help, err := parseSupplyFlags(fs, args); err != nil || help {
		return err
	}
	lock, err := supply.LoadLock(*lockPath)
	if err != nil {
		return err
	}
	arches, err := parseArches(*archFlag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("supply: create %s: %w", *outDir, err)
	}

	hc := supplyHTTPClient()
	for _, arch := range arches {
		if err := fetchOneKernel(ctx, hc, lock.Kernel, arch, *outDir, *checkScript); err != nil {
			return err
		}
	}
	if *mirrorSource {
		dst := filepath.Join(*outDir, supply.KernelSourceAssetName(lock.Kernel.Version))
		if err := ensureVerifiedAsset(ctx, hc, lock.Kernel.SourceTarball, dst, 0o444); err != nil {
			return err
		}
		fmt.Printf("supply: verified %s (%d bytes)\n", dst, lock.Kernel.SourceTarball.Size)
	}
	return nil
}

func fetchOneKernel(ctx context.Context, hc *http.Client, k supply.KernelSpec, arch, outDir, checkScript string) error {
	ka, err := k.Arch(arch)
	if err != nil {
		return err
	}
	kernelName, err := supply.KernelAssetName(arch)
	if err != nil {
		return err
	}
	kernelDst := filepath.Join(outDir, kernelName)
	configDst := filepath.Join(outDir, supply.ConfigAssetName(arch))

	if !assetPresentAndValid(kernelDst, ka.SHA256, ka.Size) || !assetPresentAndValid(configDst, ka.ConfigSHA256, ka.ConfigSize) {
		archivePin := supply.AssetPin{URL: ka.URL, SHA256: ka.ArchiveSHA256, Size: ka.ArchiveSize}
		archiveTmp, err := downloadVerifiedToTemp(ctx, hc, outDir, archivePin)
		if err != nil {
			return err
		}
		defer os.Remove(archiveTmp)

		if err := extractAndInstallMember(ctx, archiveTmp, "tar.zst", k.ArchiveMember, kernelDst, ka.Size, ka.SHA256, 0o444); err != nil {
			return err
		}
		if err := extractAndInstallMember(ctx, archiveTmp, "tar.zst", k.ConfigMember, configDst, ka.ConfigSize, ka.ConfigSHA256, 0o444); err != nil {
			return err
		}
	}

	if checkScript != "" {
		out, err := exec.CommandContext(ctx, "bash", checkScript, configDst, arch).CombinedOutput()
		if err != nil {
			return fmt.Errorf("supply: check-config failed for %s:\n%s", arch, strings.TrimSpace(string(out)))
		}
	}
	fmt.Printf("supply: kernel %s ok (%s, %d bytes; %s checked)\n", arch, kernelName, ka.Size, supply.ConfigAssetName(arch))
	return nil
}

func runMirrorVMM(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mirror-vmm", flag.ContinueOnError)
	lockPath := fs.String("lock", "guest/supply.lock", "path to guest/supply.lock")
	archFlag := fs.String("arch", "all", "architecture: amd64, arm64 or all")
	outDir := fs.String("out", "build/guest", "output directory")
	withSource := fs.Bool("source", false, "also mirror each VMM's pinned source archive")
	if help, err := parseSupplyFlags(fs, args); err != nil || help {
		return err
	}
	lock, err := supply.LoadLock(*lockPath)
	if err != nil {
		return err
	}
	arches, err := parseArches(*archFlag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("supply: create %s: %w", *outDir, err)
	}

	hc := supplyHTTPClient()
	for _, v := range lock.VMMs {
		for _, arch := range arches {
			binPin, remPin, err := v.BinaryFor(arch)
			if err != nil {
				return err
			}
			vmmDst := filepath.Join(*outDir, supply.VMMAssetName(v.Name, v.Version, arch))
			if err := ensureVerifiedAsset(ctx, hc, binPin, vmmDst, 0o555); err != nil {
				return err
			}
			if !remPin.IsEmpty() {
				remDst := filepath.Join(*outDir, supply.VMMRemoteAssetName(v.Version, arch))
				if err := ensureVerifiedAsset(ctx, hc, remPin, remDst, 0o555); err != nil {
					return err
				}
			}
			fmt.Printf("supply: mirrored %s %s (%s)\n", v.Name, v.Version, arch)
		}
		if *withSource {
			srcDst := filepath.Join(*outDir, filepath.Base(v.Source.URL))
			if err := ensureVerifiedAsset(ctx, hc, v.Source, srcDst, 0o444); err != nil {
				return err
			}
			fmt.Printf("supply: mirrored %s source (%s)\n", v.Name, filepath.Base(srcDst))
		}
	}
	return nil
}

func assetPresentAndValid(path, wantSHA string, wantSize int64) bool {
	gotSHA, gotSize, err := supply.FileDigest(path)
	return err == nil && gotSize == wantSize && strings.EqualFold(gotSHA, wantSHA)
}

func extractAndInstallMember(ctx context.Context, archivePath, format, member, dst string, wantSize int64, wantSHA string, mode os.FileMode) error {
	stageDir, err := os.MkdirTemp(filepath.Dir(dst), ".supply-extract-*")
	if err != nil {
		return fmt.Errorf("supply: create extract staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	tmpPath := filepath.Join(stageDir, filepath.Base(dst))
	if err := supply.ExtractVerifiedTarMember(ctx, archivePath, format, member, tmpPath, wantSize, wantSHA); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("supply: chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("supply: install %s: %w", dst, err)
	}
	return nil
}

func ensureVerifiedAsset(ctx context.Context, hc *http.Client, pin supply.AssetPin, dst string, mode os.FileMode) error {
	if assetPresentAndValid(dst, pin.SHA256, pin.Size) {
		return nil
	}
	if pin.IsArchive() {
		return ensureVerifiedArchiveMember(ctx, hc, pin, dst, mode)
	}
	tmp, err := downloadVerifiedToTemp(ctx, hc, filepath.Dir(dst), pin)
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("supply: chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("supply: install %s: %w", dst, err)
	}
	return nil
}

func ensureVerifiedArchiveMember(ctx context.Context, hc *http.Client, pin supply.AssetPin, dst string, mode os.FileMode) error {
	archivePin := supply.AssetPin{URL: pin.URL, SHA256: pin.ArchiveSHA256, Size: pin.ArchiveSize}
	archiveTmp, err := downloadVerifiedToTemp(ctx, hc, filepath.Dir(dst), archivePin)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	format := "tar.gz"
	if strings.HasSuffix(strings.ToLower(pin.URL), ".tar.zst") {
		format = "tar.zst"
	} else if strings.HasSuffix(strings.ToLower(pin.URL), ".tar.bz2") {
		format = "tar.bz2"
	}
	return extractAndInstallMember(ctx, archiveTmp, format, pin.ArchiveMember, dst, pin.Size, pin.SHA256, mode)
}

func downloadVerifiedToTemp(ctx context.Context, hc *http.Client, dir string, pin supply.AssetPin) (string, error) {
	tmpPath, err := vminstall.DownloadVerified(ctx, hc, dir, pin.URL, pin.Size, maxSupplyDownloadBytes, pin.SHA256)
	if err != nil {
		return "", fmt.Errorf("supply: %w", err)
	}
	return tmpPath, nil
}
