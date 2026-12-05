//go:build linux

package supervisor

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/paths"
)

// supervisorTestTools is the offline test rootfs toolset covering shell,
// Python probes, curl, git, and cache/intercept checks without touching host /usr.
var supervisorTestTools = append(
	append([]string(nil), imagetest.CoreTools...),
	"python3", "curl", "git",
)

// seedSupervisorTestImage seeds the test's paths.ImagesDir() with a sealed
// read-only Linux rootfs under the pinned default image digest and returns the
// ManifestImage record plus the unpacked rootfs path.
func seedSupervisorTestImage(t testing.TB, extraELFs ...string) (*host.ManifestImage, string) {
	t.Helper()
	rec, rfDir := imagetest.SeedStore(t, paths.ImagesDir(), supervisorTestTools, extraELFs...)
	return &host.ManifestImage{
		Ref:            rec.Ref,
		Digest:         rec.Digest,
		PlatformDigest: rec.PlatformDigest,
		RootHash:       rec.RootHash,
	}, rfDir
}
