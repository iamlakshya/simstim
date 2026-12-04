#!/usr/bin/env bash
# Offline tests for .golangci-layers.yml and scripts/lint-layers.sh (decision 0066,
# docs/research/api-architecture.md section 4.2).
#
# Exercises all five layer rules in an isolated temporary Go module (zero network
# access) to prove every forbidden import and I/O call is caught while legitimate
# imports and attach-pump / test exceptions pass cleanly.
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"
if [ -d "${root}/.tools/bin" ]; then
    export PATH="${root}/.tools/bin:${PATH}"
fi

if ! command -v golangci-lint >/dev/null 2>&1; then
    if [ -n "${CI:-}" ]; then
        echo "test-lint-layers: FAIL, golangci-lint is missing on CI runner" >&2
        exit 1
    fi
    echo "test-lint-layers: skipped (golangci-lint not found; run just setup)"
    exit 0
fi

module="$(sed -n 's/^module //p' go.mod)"
if [ -z "$module" ]; then
    echo "test-lint-layers: FAIL, could not read module path from go.mod" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

die() {
    echo "test-lint-layers: FAIL, $1" >&2
    if [ -f "$work/out" ]; then
        cat "$work/out" >&2
    fi
    exit 1
}

# 1. Config schema verification and CLI flag checks on the real repository.
golangci-lint config verify -c "${root}/.golangci-layers.yml" >"$work/out" 2>&1 || die "config verify failed"
"${root}/scripts/lint-layers.sh" --help >"$work/out" 2>&1 || die "--help exited non-zero"

set +e
"${root}/scripts/lint-layers.sh" --bogus >"$work/out" 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || die "unknown flag exited ${rc}, want 2"
grep -Fq "Try:" "$work/out" || die "unknown flag output missing Try: hint"

# 2. Clean leaf and core packages in the real repository pass --strict with 0 findings.
"${root}/scripts/lint-layers.sh" --strict ./schema ./sdk ./internal/api ./internal/proto ./internal/schema ./internal/client >"$work/out" 2>&1 \
    || die "real leaf and client packages should pass --strict"
grep -Fq "lint-layers: 0 findings." "$work/out" || die "expected 0 findings line on clean packages"

# 3. Report mode on ./internal/client exits 0 and reports 0 findings.
"${root}/scripts/lint-layers.sh" ./internal/client >"$work/out" 2>&1 \
    || die "report mode on ./internal/client must exit 0"
grep -Fq "lint-layers: 0 findings." "$work/out" || die "expected 0 findings in clean report mode"

# 4. Build an isolated temporary Go module with local stub dependencies so every
#    rule in .golangci-layers.yml is tested offline without touching the repo.
mod="$work/mod"
mkdir -p \
    "$mod/stubs/cobra" \
    "$mod/stubs/pflag" \
    "$mod/stubs/charm" \
    "$mod/stubs/term" \
    "$mod/stubs/jsonschema-go/jsonschema" \
    "$mod/schema" \
    "$mod/sdk" \
    "$mod/internal/brand" \
    "$mod/internal/api" \
    "$mod/internal/proto" \
    "$mod/internal/schema" \
    "$mod/internal/wall/chv" \
    "$mod/internal/wallpins" \
    "$mod/internal/host" \
    "$mod/internal/egress" \
    "$mod/internal/supervisor" \
    "$mod/internal/engine" \
    "$mod/internal/client/clienttest" \
    "$mod/internal/onboard" \
    "$mod/internal/provider/demo" \
    "$mod/internal/cli" \
    "$mod/internal/tui" \
    "$mod/internal/stdioapi" \
    "$mod/internal/mcp"

cat >"$mod/stubs/cobra/go.mod" <<'EOF'
module github.com/spf13/cobra
go 1.22
EOF
cat >"$mod/stubs/cobra/cobra.go" <<'EOF'
package cobra
type Command struct{}
EOF

cat >"$mod/stubs/pflag/go.mod" <<'EOF'
module github.com/spf13/pflag
go 1.22
EOF
cat >"$mod/stubs/pflag/pflag.go" <<'EOF'
package pflag
type FlagSet struct{}
EOF

cat >"$mod/stubs/charm/go.mod" <<'EOF'
module charm.land/bubbletea/v2
go 1.22
EOF
mkdir -p "$mod/stubs/charm"
cat >"$mod/stubs/charm/tea.go" <<'EOF'
package tea
type Msg any
EOF

cat >"$mod/stubs/term/go.mod" <<'EOF'
module golang.org/x/term
go 1.22
EOF
cat >"$mod/stubs/term/term.go" <<'EOF'
package term
func IsTerminal(int) bool { return false }
EOF

cat >"$mod/stubs/jsonschema-go/go.mod" <<'EOF'
module github.com/google/jsonschema-go
go 1.22
EOF
cat >"$mod/stubs/jsonschema-go/jsonschema/schema.go" <<'EOF'
package jsonschema
type Schema struct{}
EOF

cat >"$mod/go.mod" <<EOF
module ${module}

go 1.22

require (
	charm.land/bubbletea/v2 v2.0.0
	github.com/google/jsonschema-go v0.0.1
	github.com/spf13/cobra v1.0.0
	github.com/spf13/pflag v1.0.0
	golang.org/x/term v0.1.0
)

replace (
	charm.land/bubbletea/v2 => ./stubs/charm
	github.com/google/jsonschema-go => ./stubs/jsonschema-go
	github.com/spf13/cobra => ./stubs/cobra
	github.com/spf13/pflag => ./stubs/pflag
	golang.org/x/term => ./stubs/term
)
EOF

cp "${root}/.golangci-layers.yml" "$mod/.golangci-layers.yml"

# Populate clean baseline packages covering all legitimate layer edges.
cat >"$mod/internal/brand/brand.go" <<'EOF'
package brand
const Name = "demo"
EOF

cat >"$mod/internal/api/api.go" <<'EOF'
package api
type Info struct{ Name string }
EOF

cat >"$mod/internal/proto/proto.go" <<EOF
package proto
import "${module}/internal/brand"
var Magic = brand.Name
EOF

cat >"$mod/schema/schema.go" <<EOF
package schema
import (
	"github.com/google/jsonschema-go/jsonschema"
	"${module}/internal/brand"
)
var _ = jsonschema.Schema{}
var ID = brand.Name
EOF

cat >"$mod/sdk/sdk.go" <<EOF
package sdk
import (
	"${module}/internal/brand"
	"${module}/schema"
)
var _ = brand.Name
var _ = schema.ID
EOF

cat >"$mod/internal/schema/schema.go" <<EOF
package schema
import (
	"github.com/google/jsonschema-go/jsonschema"
	"${module}/internal/brand"
	pub "${module}/schema"
)
var _ = jsonschema.Schema{}
var ID = pub.ID + brand.Name
EOF

cat >"$mod/internal/wall/wall.go" <<'EOF'
package wall
type Level int
EOF

cat >"$mod/internal/wall/chv/chv.go" <<'EOF'
package chv
const Name = "chv"
EOF

cat >"$mod/internal/wallpins/pins.go" <<'EOF'
package wallpins
const Version = "1"
EOF

cat >"$mod/internal/host/host.go" <<'EOF'
package host
const Name = "host"
EOF

cat >"$mod/internal/egress/egress.go" <<'EOF'
package egress
const Name = "egress"
EOF

cat >"$mod/internal/supervisor/supervisor.go" <<'EOF'
package supervisor
const Name = "sup"
EOF

cat >"$mod/internal/engine/engine.go" <<EOF
package engine
import (
	"${module}/internal/api"
	"${module}/internal/client"
)
var _ = api.Info{}
var _ = client.OK
EOF

cat >"$mod/internal/client/client.go" <<EOF
package client
import (
	"${module}/internal/api"
	"${module}/internal/wallpins"
)
const OK = wallpins.Version
var _ = api.Info{}
EOF

# Attach pump and term_*.go may import golang.org/x/term and use os.Std* / os.Getenv.
cat >"$mod/internal/client/attach.go" <<'EOF'
package client
import (
	"os"
	"golang.org/x/term"
)
func AttachCheck() bool {
	_ = os.Stdin
	_ = os.Stdout
	_ = os.Stderr
	_ = os.Getenv("TERM")
	return term.IsTerminal(0)
}
EOF

cat >"$mod/internal/client/term_helper.go" <<'EOF'
package client
import "golang.org/x/term"
func TermCheck() bool { return term.IsTerminal(0) }
EOF

# Tests and clienttest are excluded from layer rules and forbidigo.
cat >"$mod/internal/client/client_test.go" <<'EOF'
package client
import (
	"fmt"
	"os"
	"testing"
)
func TestAllowedInTest(t *testing.T) {
	_ = os.Getenv("PATH")
	_ = os.Stderr
	_, _ = fmt.Println("ok")
}
EOF

cat >"$mod/internal/client/clienttest/helper.go" <<'EOF'
package clienttest
import "os"
func Env() string { return os.Getenv("PATH") }
EOF

# internal/onboard importing internal/client MUST pass (verifies internal/cli$
# never falsely prefix-matches internal/client).
cat >"$mod/internal/onboard/onboard.go" <<EOF
package onboard
import "${module}/internal/client"
const OK = client.OK
EOF

cat >"$mod/internal/provider/demo/demo.go" <<EOF
package demo
import "${module}/internal/client"
const OK = client.OK
EOF

# Adapters may import cobra, pflag, charm, term, wallpins, engine, schema, client.
cat >"$mod/internal/cli/cli.go" <<EOF
package cli
import (
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"
	"${module}/internal/engine"
	"${module}/internal/schema"
	"${module}/internal/wallpins"
)
var (
	_ = cobra.Command{}
	_ = pflag.FlagSet{}
	_ = term.IsTerminal
	_ = schema.ID
	_ = wallpins.Version
	_ = engine.OK
)
EOF
echo 'const OK = "ok"' >>"$mod/internal/engine/engine.go"

cat >"$mod/internal/tui/tui.go" <<EOF
package tui
import (
	tea "charm.land/bubbletea/v2"
	"${module}/internal/engine"
)
var _ tea.Msg
var _ = engine.OK
EOF

cat >"$mod/internal/stdioapi/stdio.go" <<EOF
package stdioapi
import "${module}/internal/engine"
var _ = engine.OK
EOF

cat >"$mod/internal/mcp/mcp.go" <<EOF
package mcp
import "${module}/internal/engine"
var _ = engine.OK
EOF

# Baseline fixture module MUST pass --strict with 0 findings.
(cd "$mod" && "${root}/scripts/lint-layers.sh" --strict --config "$mod/.golangci-layers.yml" ./...) >"$work/out" 2>&1 \
    || die "clean fixture module failed --strict"
grep -Fq "lint-layers: 0 findings." "$work/out" || die "clean fixture module did not report 0 findings"

# Plant violating files across all 5 rules simultaneously (testing every rule,
# unlimited findings, uniq-by-line: false, and the summary table in one pass).
# Note: avoid import cycles (e.g. client->cli when cli->engine->client), so keep
# client's adapter check on internal/mcp and engine's on internal/cli/tui/stdioapi.
cat >"$mod/internal/engine/bad_rules.go" <<EOF
package engine
import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"${module}/internal/host"
)
var (
	_ = cobra.Command{}
	_ = term.IsTerminal
	_ = host.Name
)
func badEngineIO() {
	_, _ = fmt.Println(os.Stdout, os.Stderr, os.Stdin, os.Getenv("X"))
}
EOF

cat >"$mod/internal/onboard/bad_rules.go" <<EOF
package onboard
import (
	"github.com/spf13/pflag"
	_ "${module}/internal/cli"
	_ "${module}/internal/tui"
	_ "${module}/internal/stdioapi"
	_ "${module}/internal/mcp"
)
var _ = pflag.FlagSet{}
EOF

cat >"$mod/internal/provider/demo/bad_rules.go" <<'EOF'
package demo
import tea "charm.land/bubbletea/v2"
var _ tea.Msg
EOF

cat >"$mod/internal/client/nonattach.go" <<EOF
package client
import (
	"fmt"
	"os"

	"golang.org/x/term"
	"${module}/internal/wall/chv"
)
var (
	_ = term.IsTerminal
	_ = chv.Name
)
func badClientIO() {
	_, _ = fmt.Printf("%v %s", os.Stderr, os.Getenv("X"))
}
EOF

cat >"$mod/internal/cli/bad_wall.go" <<EOF
package cli
import "${module}/internal/wall"
var _ wall.Level
EOF

cat >"$mod/internal/tui/bad_host.go" <<EOF
package tui
import "${module}/internal/host"
var _ = host.Name
EOF

cat >"$mod/internal/stdioapi/bad_egress.go" <<EOF
package stdioapi
import "${module}/internal/egress"
var _ = egress.Name
EOF

cat >"$mod/internal/mcp/bad_supervisor.go" <<EOF
package mcp
import "${module}/internal/supervisor"
var _ = supervisor.Name
EOF

cat >"$mod/schema/bad_leaf.go" <<EOF
package schema
import "${module}/internal/api"
var _ = api.Info{}
EOF

cat >"$mod/sdk/bad_leaf.go" <<EOF
package sdk
import "${module}/internal/engine"
var _ = engine.OK
EOF

cat >"$mod/internal/schema/bad_leaf.go" <<EOF
package schema
import (
	"golang.org/x/term"
	"${module}/internal/api"
)
var _ = term.IsTerminal
var _ = api.Info{}
EOF

cat >"$mod/internal/api/bad_leaf.go" <<EOF
package api
import "${module}/internal/brand"
var _ = brand.Name
EOF

cat >"$mod/internal/proto/bad_leaf.go" <<EOF
package proto
import "${module}/internal/api"
var _ = api.Info{}
EOF

# Remove engine->client temporarily only for an isolated client->cli cycle-free check later;
# first run strict across all planted violations above.
set +e
(cd "$mod" && "${root}/scripts/lint-layers.sh" --strict --config "$mod/.golangci-layers.yml" ./...) >"$work/out" 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || die "expected --strict exit 1 with violations planted, got ${rc}"

for expect in \
    "internal/engine/bad_rules.go:" \
    "layer-no-adapters" \
    "internal/onboard/bad_rules.go:" \
    "internal/provider/demo/bad_rules.go:" \
    "internal/client/nonattach.go:" \
    "layer-no-term" \
    "internal/cli/bad_wall.go:" \
    "internal/tui/bad_host.go:" \
    "internal/stdioapi/bad_egress.go:" \
    "internal/mcp/bad_supervisor.go:" \
    "layer-no-host-packages" \
    "schema/bad_leaf.go:" \
    "layer-public-schema-leaf" \
    "sdk/bad_leaf.go:" \
    "layer-sdk-leaf" \
    "internal/schema/bad_leaf.go:" \
    "layer-schema-leaf" \
    "internal/api/bad_leaf.go:" \
    "layer-api-leaf" \
    "internal/proto/bad_leaf.go:" \
    "layer-proto-leaf" \
    "use of \`os.Stdout\` forbidden" \
    "use of \`os.Stderr\` forbidden" \
    "use of \`os.Stdin\` forbidden" \
    "use of \`os.Getenv\` forbidden" \
    "use of \`fmt.Println\` forbidden" \
    "use of \`fmt.Printf\` forbidden" \
    "depguard/layer-no-adapters" \
    "depguard/layer-no-term" \
    "depguard/layer-no-host-packages" \
    "depguard/layer-public-schema-leaf" \
    "depguard/layer-sdk-leaf" \
    "depguard/layer-schema-leaf" \
    "depguard/layer-api-leaf" \
    "depguard/layer-proto-leaf" \
    "forbidigo"
do
    grep -Fq "$expect" "$work/out" || die "expected ${expect} in violation report"
done

# Verify attach pump, term helper, tests and clienttest stayed clean (no false positives).
for clean_file in \
    "internal/client/attach.go:" \
    "internal/client/term_helper.go:" \
    "internal/client/client_test.go:" \
    "internal/client/clienttest/helper.go:" \
    "internal/onboard/onboard.go:" \
    "internal/cli/cli.go:"
do
    if grep -Fq "$clean_file" "$work/out"; then
        die "unexpected finding in clean file ${clean_file}"
    fi
done

# Also verify report mode (without --strict) exits 0 and prints the summary table on the exact same violations.
(cd "$mod" && "${root}/scripts/lint-layers.sh" --config "$mod/.golangci-layers.yml" ./...) >"$work/out" 2>&1 \
    || die "report mode must exit 0 when layer findings exist"
grep -Fq "lint-layers summary:" "$work/out" || die "report mode missing summary table"

# Verify internal/client importing internal/cli (distinct from internal/client) is caught.
rm -f \
    "$mod/schema/bad_leaf.go" \
    "$mod/sdk/bad_leaf.go" \
    "$mod/internal/engine/bad_rules.go" \
    "$mod/internal/onboard/bad_rules.go" \
    "$mod/internal/provider/demo/bad_rules.go" \
    "$mod/internal/client/nonattach.go" \
    "$mod/internal/cli/bad_wall.go" \
    "$mod/internal/tui/bad_host.go" \
    "$mod/internal/stdioapi/bad_egress.go" \
    "$mod/internal/mcp/bad_supervisor.go" \
    "$mod/internal/schema/bad_leaf.go" \
    "$mod/internal/api/bad_leaf.go" \
    "$mod/internal/proto/bad_leaf.go"

cat >"$mod/internal/cli/cli.go" <<EOF
package cli
import "${module}/internal/wallpins"
var _ = wallpins.Version
EOF
cat >"$mod/internal/client/bad_cli.go" <<EOF
package client
import _ "${module}/internal/cli"
EOF
set +e
(cd "$mod" && "${root}/scripts/lint-layers.sh" --strict --config "$mod/.golangci-layers.yml" ./internal/client) >"$work/out" 2>&1
rc=$?
set -e
rm -f "$mod/internal/client/bad_cli.go"
[ "$rc" -eq 1 ] || die "expected internal/client importing internal/cli to fail --strict, got ${rc}"
grep -Fq "layer-no-adapters" "$work/out" || die "expected layer-no-adapters for client->cli"

# Report mode must STILL fail on Go compile/typecheck errors (never silently exit 0).
cat >"$mod/internal/engine/broken.go" <<'EOF'
package engine
var Broken = doesNotExist
EOF
set +e
(cd "$mod" && "${root}/scripts/lint-layers.sh" --config "$mod/.golangci-layers.yml" ./internal/engine) >"$work/out" 2>&1
rc=$?
set -e
rm -f "$mod/internal/engine/broken.go"
[ "$rc" -ne 0 ] || die "report mode must fail on typecheck errors"
grep -Fq "Try:" "$work/out" || die "typecheck failure missing Try: hint"

echo "test-lint-layers: ok (all 5 layer rules and report/strict modes verified)"
