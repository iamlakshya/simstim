package supply

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/supply/semver"
)

func buildLaunchItem(release, arch, assetDir, baseURL string, require bool) (Item, bool, error) {
	assetName := launch.AssetName(arch)
	binPath := filepath.Join(assetDir, assetName)
	if _, err := os.Stat(binPath); err != nil {
		if require {
			return Item{}, false, fmt.Errorf("supply: missing launcher binary %s: %w. Try: build ./cmd/launch for linux/%s first", binPath, err, arch)
		}
		return Item{}, false, nil
	}
	sum, size, err := FileDigest(binPath)
	if err != nil {
		return Item{}, false, err
	}
	ver := strings.TrimPrefix(strings.TrimSpace(release), "v")
	if _, err := semver.Parse(ver); err != nil {
		return Item{}, false, fmt.Errorf("supply: launcher release version %q: %w", release, err)
	}
	envPath := filepath.Join(assetDir, launch.EnvelopeAssetName(arch))
	rawEnv, err := os.ReadFile(filepath.Clean(envPath))
	if err != nil {
		return Item{}, false, fmt.Errorf("supply: read launcher envelope %s: %w. Try: run cmd/supply launch-envelope first", envPath, err)
	}
	env, derr := launch.DecodeEnvelope(rawEnv)
	if derr != nil {
		return Item{}, false, derr
	}
	if env.Arch != arch || env.Version != ver || env.SHA256 != strings.ToLower(sum) {
		return Item{}, false, fmt.Errorf("supply: %s does not match %s (%s %s). Try: regenerate %s", envPath, assetName, ver, arch, launch.EnvelopeAssetName(arch))
	}
	fsv, _, err := FileFSVerityDigest(binPath)
	if err != nil {
		return Item{}, false, err
	}
	return Item{
		Kind:     launch.Role,
		Name:     brand.LaunchBinary,
		Version:  ver,
		Arch:     arch,
		Asset:    assetName,
		SHA256:   strings.ToLower(sum),
		FSVerity: fsv,
		Size:     size,
		URL:      baseURL + "/" + assetName,
		Licence:  "Apache-2.0",
	}, true, nil
}
