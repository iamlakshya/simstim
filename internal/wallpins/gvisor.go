package wallpins

import (
	"fmt"
	"maps"
	"slices"
)

// Pinned upstream gVisor release metadata matching guest/supply.lock.
const (
	// GVisorVersion is the upstream storage path release identifier.
	GVisorVersion = "20261123.1"
	// GVisorRelease is the pinned upstream gVisor release tag.
	GVisorRelease = "release-" + GVisorVersion
	// GVisorCommit is the git commit of GVisorRelease in google/gvisor.
	GVisorCommit = "81f68cb7d4661a9313d891a1758a765abe8eb27e"
	// GVisorRuntimeArtifactName is the directory and receipt stem under artefacts/runtime/.
	GVisorRuntimeArtifactName = "gvisor-" + GVisorRelease
)

// GVisorPin describes the pinned upstream gVisor tarball and required runtime
// binaries for one CPU architecture.
type GVisorPin struct {
	Arch          string
	UpstreamArch  string
	Release       string
	TarballURL    string
	TarballSHA256 string
	TarballSize   int64
	Binaries      map[string]string // clean tar path -> lowercase SHA-256 hex
}

var gvisorRequiredBinaries = []string{
	"runsc",
	"gvisor-bin/gvisor_sentry",
	"gvisor-bin/gvisor-sentry-prewarmer",
	"gvisor-bin/gvisor-proc-umounter",
	"gvisor-bin/runsc-fd-parking",
}

var gvisorPins = map[string]GVisorPin{
	"amd64": {
		Arch:          "amd64",
		UpstreamArch:  "x86_64",
		Release:       GVisorRelease,
		TarballURL:    "https://storage.googleapis.com/gvisor/releases/release/" + GVisorVersion + "/x86_64/gvisor.tar.bz2",
		TarballSHA256: "95c23cd8eda66eab351717e5ee2b1a5703f848bb73ac855a7b281e1c6cd178e8",
		TarballSize:   84944091,
		Binaries: map[string]string{
			"runsc":                              "540c5824b3df0786a7a12ce06c9c9b0e05447a4543bcd859dd6b34bf67b218fb",
			"gvisor-bin/gvisor_sentry":           "572209d25162a1643bc7f1212201dccead4bbd1a8e59b69ba227c8afa5353df4",
			"gvisor-bin/gvisor-sentry-prewarmer": "f042cd65806680fd109d18d588c52a97c4f56eb4270d3b2033dce74e6049e672",
			"gvisor-bin/gvisor-proc-umounter":    "b3bbbaef5ddc62084e5febd19d3acca14f3d42b2a25d8552fb40def699467019",
			"gvisor-bin/runsc-fd-parking":        "03af90d07ea466c10ecc3e3ba839b2a59540959dd3286aea3886917cba850c11",
		},
	},
	"arm64": {
		Arch:          "arm64",
		UpstreamArch:  "aarch64",
		Release:       GVisorRelease,
		TarballURL:    "https://storage.googleapis.com/gvisor/releases/release/" + GVisorVersion + "/aarch64/gvisor.tar.bz2",
		TarballSHA256: "0088b9c58959f58118c27375a1941db31fd9f3c62e484c4ed2094f25dda693bf",
		TarballSize:   77920389,
		Binaries: map[string]string{
			"runsc":                              "67efdf157c23e8410dc68601b7dcc048f2a30bf123dacb00e107228a174e076f",
			"gvisor-bin/gvisor_sentry":           "2206f534b6b567602c9d542ab654e44e6ef0138bb14dd6931361d4550af560aa",
			"gvisor-bin/gvisor-sentry-prewarmer": "1bbe2fa50f27c85a4c295cadd868e4fcbbe2aebb8c5b3aa0e57f324ae9d23557",
			"gvisor-bin/gvisor-proc-umounter":    "8ddecb8894b332be68e84faa073c073bbf1d6f046974d411fc02db03a73fde90",
			"gvisor-bin/runsc-fd-parking":        "e41db2da554154f282f2829a664a2c4234c163b9da74fc9b4388126223c7090c",
		},
	},
}

// GVisorRequiredBinaries returns the upstream runsc binary and gvisor-bin
// sidecars that GVisorRelease executes when starting a sandbox.
func GVisorRequiredBinaries() []string {
	return slices.Clone(gvisorRequiredBinaries)
}

// GVisorForArch returns a copy of the pinned upstream gVisor release metadata
// for arch.
func GVisorForArch(arch string) (GVisorPin, error) {
	pin, ok := gvisorPins[arch]
	if !ok {
		return GVisorPin{}, fmt.Errorf("gvisor: unsupported architecture %q (need amd64 or arm64). Try: use an amd64 or arm64 Linux host", arch)
	}
	pin.Binaries = maps.Clone(pin.Binaries)
	return pin, nil
}
