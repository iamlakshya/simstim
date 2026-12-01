// Package version holds build information for both binaries.
package version

import (
	"runtime/debug"
	"strings"
)

const defaultVersion = "0.0.0-dev"

// Version is set at build time with -ldflags "-X github.com/iamlakshya/simstim/internal/version.Version=…".
// Binary entry points call Resolve once at startup so a `go install
// <module>@vX.Y.Z` build adopts the module's version from Go's build
// information without performing work in init().
var Version = defaultVersion

// Protocol is the wire protocol version. The major number changes only on a breaking change.
const Protocol = "1.0"

// readBuildInfo is a test hook for debug.ReadBuildInfo.
var readBuildInfo = debug.ReadBuildInfo

// Current returns the effective version: the linker-injected Version when set,
// else the main module's version from Go's build information, else "0.0.0-dev".
func Current() string {
	if Version != "" && Version != defaultVersion {
		return Version
	}
	if v := moduleVersion(); v != "" {
		return v
	}
	return defaultVersion
}

// Resolve updates Version from Go's build information when no linker version
// was injected and returns the effective version. Call once from each binary's
// main() composition root instead of mutating Version in init().
func Resolve() string {
	Version = Current()
	return Version
}

// moduleVersion is the main module's version when the go command recorded
// one, without its leading "v": "0.1.0" for go install …@v0.1.0.
func moduleVersion() string {
	bi, ok := readBuildInfo()
	if !ok || bi == nil {
		return ""
	}
	v := bi.Main.Version
	if v == "" || v == "(devel)" || strings.Contains(v, "+dirty") {
		return ""
	}
	return strings.TrimPrefix(v, "v")
}

// Module is the client's module path, such as github.com/<owner>/<repo>, from
// Go's build information; it says where the releases are.
func Module() string {
	if bi, ok := readBuildInfo(); ok && bi != nil && bi.Main.Path != "" {
		return bi.Main.Path
	}
	return ""
}
