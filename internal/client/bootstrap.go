package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
	"github.com/iamlakshya/simstim/internal/version"
)

// HelperVersion names the folder the helper is installed into on hosts for s.
// It changes with every build of the helpers, so running sessions keep their
// own binary while new sessions use the new one.
func (s *Store) HelperVersion() string {
	h := s.HostBinaries().Version()
	if h == "" {
		return version.Version
	}
	v := strings.NewReplacer("/", "-", "+", "-").Replace(version.Version)
	return v + "-" + h[:8]
}

// HelperVersion delegates to the default Store.
func HelperVersion() string { return DefaultStore().HelperVersion() }

// Platform is a host's operating system and architecture.
type Platform struct {
	OS, Arch string
	// Installed is true when the matching helper is already on the host and,
	// when this client has helper digests, its SHA-256 matches.
	Installed bool
	// DigestMismatch is true when a helper binary is at the expected path on
	// the host, but its SHA-256 does not match this client's digest.
	DigestMismatch bool
}

const (
	helperPresentMarker        = "__HELPER_PRESENT__"
	helperDigestMismatchMarker = "__HELPER_DIGEST_MISMATCH__"
	helperDigestNoToolMarker   = "__HELPER_DIGEST_NO_TOOL__"
	helperOutdatedMarker       = "__HELPER_OUTDATED__"
)

// HelperOutdatedInfo describes a host that has another helper version
// installed instead of the one this client expects.
type HelperOutdatedInfo struct {
	Host      string `json:"host,omitempty"`
	Installed string `json:"installed"`
	Wanted    string `json:"wanted"`
}

// helperOutdatedError is an internal dial error returned when the host lacks
// this client's versioned helper binary while another helper version is
// already installed.
type helperOutdatedError struct {
	installed string
}

func (e helperOutdatedError) Error() string {
	return "the helper is out of date: " + e.installed
}

func helperOutdatedUserError(wanted, hostName, installed, hint string) *UserError {
	cleanOld := api.CleanText(strings.TrimSpace(installed), 128)
	if cleanOld == "" {
		cleanOld = "unknown"
	}
	data, _ := json.Marshal(HelperOutdatedInfo{
		Host:      hostName,
		Installed: cleanOld,
		Wanted:    wanted,
	})
	return &UserError{
		Msg:  fmt.Sprintf("%s has helper %s, and this client needs %s", hostName, cleanOld, wanted),
		Hint: hint,
		Code: "helper_outdated",
		Data: data,
		Kind: KindFailed,
	}
}

// ParseHelperOutdated extracts the installed and wanted helper versions from
// a helper_outdated UserError.
func ParseHelperOutdated(err error) (HelperOutdatedInfo, bool) {
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "helper_outdated" {
		return HelperOutdatedInfo{}, false
	}
	var info HelperOutdatedInfo
	if len(ue.Data) > 0 && json.Unmarshal(ue.Data, &info) == nil && info.Installed != "" {
		info.Installed = api.CleanText(strings.TrimSpace(info.Installed), 128)
		info.Wanted = api.CleanText(strings.TrimSpace(info.Wanted), 128)
		if info.Wanted == "" {
			info.Wanted = HelperVersion()
		}
		return info, true
	}
	return HelperOutdatedInfo{}, false
}

func parseHelperOutdatedMarker(raw string) (string, bool) {
	prefix := helperOutdatedMarker + ":"
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if _, after, ok := strings.Cut(line, prefix); ok {
			ver := api.CleanText(strings.TrimSpace(after), 128)
			if ver == "" {
				ver = "unknown"
			}
			return ver, true
		}
	}
	return "", false
}

// waitBridgeStartFailure closes stdin and gives a bridge process that failed
// during startup (such as a missing/outdated helper or digest check) a brief
// window to flush stderr and exit before killing it.
func waitBridgeStartFailure(proc Proc) (stderr string, waitErr error) {
	_ = proc.Stdin().Close()
	waitCh := make(chan error, 1)
	go func() { waitCh <- proc.Wait() }()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		proc.Kill()
		waitErr = <-waitCh
	}
	return strings.TrimSpace(proc.Stderr()), waitErr
}

// classifyBridgeStartError waits for a failed bridge process to flush stderr
// and turns helper digest, outdated, missing, host-key and reachability
// failures into the same errors across Dial and streaming bridge paths.
func classifyBridgeStartError(ctx context.Context, h Host, proc Proc, hint string, err error) error {
	raw, waitErr := waitBridgeStartFailure(proc)
	if strings.Contains(raw, helperDigestMismatchMarker) {
		return &UserError{
			Msg:  fmt.Sprintf("the %s helper on %s does not match this client's digest", brand.Name, h.Name),
			Hint: brand.Name + " host upgrade " + ShellQuote(h.Name) + " (reinstalls the helper)",
			Code: "digest_mismatch",
			Kind: KindFailed,
		}
	}
	if strings.Contains(raw, helperDigestNoToolMarker) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot check the %s helper's SHA-256 on %s: neither sha256sum nor shasum is installed", brand.Name, h.Name),
			Hint: "Install coreutils (sha256sum) on " + h.Name + ", then try again.",
			Code: "digest_mismatch",
			Kind: KindFailed,
		}
	}
	if old, ok := parseHelperOutdatedMarker(raw); ok {
		return helperOutdatedError{installed: old}
	}
	if strings.Contains(raw, "No such file") || strings.Contains(raw, "not found") {
		return ErrNotInstalled
	}
	if raw == "" {
		return err
	}
	if errors.Is(waitErr, ErrUnreachable) {
		if ke := storeFromContext(ctx).hostKeyChangedError(h, raw); ke != nil {
			return ke
		}
		return &UserError{Msg: fmt.Sprintf("cannot reach %s: %s", h.Name, tailStderr(raw)), Hint: hint, Code: "unreachable"}
	}
	if ke := storeFromContext(ctx).hostKeyChangedError(h, raw); ke != nil {
		return ke
	}
	return &UserError{Msg: fmt.Sprintf("the helper on %s did not start: %s", h.Name, tailStderr(raw)), Hint: brand.Name + " host doctor " + ShellQuote(h.Name), Code: "helper_failed"}
}

// streamBridgeStartError classifies a bridge startup failure on a streaming
// path (openBridgeStream, OpenStreamOp) that never installs a helper silently.
// An outdated helper becomes helper_outdated and a missing helper becomes
// helper_missing, both pointing to `host upgrade`.
func streamBridgeStartError(ctx context.Context, h Host, proc Proc, hint string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = proc.Stdin().Close()
		proc.Kill()
		_ = proc.Wait()
		return ctxErr
	}
	cerr := classifyBridgeStartError(ctx, h, proc, hint, err)
	var outdated helperOutdatedError
	if errors.As(cerr, &outdated) {
		return helperOutdatedUserError(storeFromContext(ctx).HelperVersion(), h.Name, outdated.installed, brand.Name+" host upgrade "+ShellQuote(h.Name))
	}
	if errors.Is(cerr, ErrNotInstalled) {
		return &UserError{
			Msg:  fmt.Sprintf("the %s helper is not installed on %s", brand.Name, h.Name),
			Hint: brand.Name + " host upgrade " + ShellQuote(h.Name),
			Code: "helper_missing",
			Kind: KindFailed,
		}
	}
	return cerr
}

// helperDigestsOverride overrides Store.HostBinaries().Digests() in tests.
var helperDigestsOverride func() []hostbinaries.HelperDigest

func helperDigestsFor(st *Store) []hostbinaries.HelperDigest {
	if helperDigestsOverride != nil {
		return helperDigestsOverride()
	}
	return st.HostBinaries().Digests()
}

// ensureHelpers ensures host helpers are available before probing a host. Tests replace it.
var ensureHelpers = EnsureHelpers

// unameCasePattern returns the POSIX case pattern matching `uname -s`:`uname -m`
// for a Go OS and architecture.
func unameCasePattern(goos, goarch string) string {
	var osNames []string
	switch goos {
	case "linux":
		osNames = []string{"Linux"}
	case "darwin":
		osNames = []string{"Darwin"}
	default:
		osNames = []string{goos}
	}
	var archNames []string
	switch goarch {
	case "amd64":
		archNames = []string{"x86_64", "amd64"}
	case "arm64":
		archNames = []string{"aarch64", "arm64"}
	default:
		archNames = []string{goarch}
	}
	patterns := make([]string, 0, len(osNames)*len(archNames))
	for _, o := range osNames {
		for _, a := range archNames {
			patterns = append(patterns, o+":"+a)
		}
	}
	return strings.Join(patterns, "|")
}

// helperDigestWantShell builds a POSIX shell fragment that sets $want to the
// expected SHA-256 hex digest for the host's `uname -s`:`uname -m`, or leaves
// it empty if digests has no entry for this platform.
func helperDigestWantShell(digests []hostbinaries.HelperDigest) string {
	var b strings.Builder
	b.WriteString(`want=""; case "$(uname -s):$(uname -m)" in `)
	for _, d := range digests {
		fmt.Fprintf(&b, `%s) want=%s ;; `, unameCasePattern(d.OS, d.Arch), d.SHA256)
	}
	b.WriteString("esac")
	return b.String()
}

// sha256CheckShell builds a POSIX shell fragment that verifies pathExpr against
// wantExpr using sha256sum or shasum -a 256 (avoiding GNU-only flags such as
// --quiet). On match it runs onMatch (or ":" when empty); on mismatch it runs
// onMismatch; when neither tool is available it runs onNoTool.
func sha256CheckShell(wantExpr, pathExpr, onMatch, onMismatch, onNoTool string) string {
	if onMatch == "" {
		onMatch = ":"
	}
	return fmt.Sprintf(
		`if command -v sha256sum >/dev/null 2>&1; then `+
			`if { printf '%%s  %%s' %s %s; echo; } | sha256sum -c - >/dev/null 2>&1; then %s; else %s; fi; `+
			`elif command -v shasum >/dev/null 2>&1; then `+
			`if { printf '%%s  %%s' %s %s; echo; } | shasum -a 256 -c - >/dev/null 2>&1; then %s; else %s; fi; `+
			`else %s; fi`,
		wantExpr, pathExpr, onMatch, onMismatch,
		wantExpr, pathExpr, onMatch, onMismatch,
		onNoTool,
	)
}

// probeCommand builds the remote POSIX shell command that reads the host's
// platform and checks whether the matching helper is installed. When digests
// is non-empty, an installed helper counts as present only when its SHA-256
// matches the digest for the host's platform.
func probeCommand(ver string, digests []hostbinaries.HelperDigest) string {
	helper := RemoteHelper(ver)
	if len(digests) == 0 {
		return fmt.Sprintf(`uname -sm; test -x %s && echo %s; true`, helper, helperPresentMarker)
	}
	return strings.Join([]string{
		"uname -sm",
		"h=" + helper,
		`if [ -f "$h" ] && [ -x "$h" ]; then ` + helperDigestWantShell(digests) + `; ` +
			`if [ -z "$want" ]; then echo ` + helperDigestMismatchMarker + `; else ` +
			sha256CheckShell(`"$want"`, `"$h"`, `echo `+helperPresentMarker, `echo `+helperDigestMismatchMarker, `echo `+helperDigestNoToolMarker) + `; fi; fi`,
		"true",
	}, "; ")
}

// helperMissingOrOutdatedShell returns a POSIX shell check for a missing
// versioned helper binary that distinguishes "no helper at all" from "an
// older (or other) helper is installed under bin/current or bin/*".
func helperMissingOrOutdatedShell(ver string) []string {
	binDir := fmt.Sprintf(`"$HOME/.local/share/%s/bin"`, brand.Name)
	bin := brand.HostBinary
	return []string{
		"b=" + binDir,
		"h=" + RemoteHelper(ver),
		`if [ ! -e "$h" ]; then ` +
			`old=""; ` +
			`if [ -e "$b/current/` + bin + `" ]; then ` +
			`cur=$(readlink "$b/current" 2>/dev/null || true); cur=${cur%/}; old=${cur##*/}; ` +
			`fi; ` +
			`if [ -z "$old" ]; then ` +
			`for cand in "$b"/*/` + bin + `; do ` +
			`[ -e "$cand" ] || continue; d=${cand%/*}; v=${d##*/}; [ "$v" = "current" ] && continue; old="$v"; ` +
			`done; fi; ` +
			`if [ -z "$old" ] && [ -e "$b/current/` + bin + `" ]; then old="unknown"; fi; ` +
			`if [ -n "$old" ]; then printf '%s:%s\n' "` + helperOutdatedMarker + `" "$old" >&2; ` +
			`else echo "No such file or directory: $h" >&2; fi; ` +
			`exit 127; fi`,
	}
}

// bridgeCommand builds the remote POSIX shell command that starts the host
// helper's bridge. When digests is non-empty, it checks the helper's SHA-256
// on the host with sha256sum -c (or shasum -a 256 -c) and starts the bridge
// only when the digest matches (spec 14.9.2).
func bridgeCommand(ver string, idleExit int, digests []hostbinaries.HelperDigest) string {
	args := "bridge"
	if idleExit > 0 {
		args = fmt.Sprintf("bridge --idle-exit %d", idleExit)
	}
	steps := helperMissingOrOutdatedShell(ver)
	if len(digests) > 0 {
		steps = append(steps,
			`if [ ! -f "$h" ]; then echo "`+helperDigestMismatchMarker+`" >&2; exit 66; fi`,
			helperDigestWantShell(digests),
			`if [ -z "$want" ]; then echo "`+helperDigestMismatchMarker+`" >&2; exit 66; fi`,
			sha256CheckShell(`"$want"`, `"$h"`, "", `echo "`+helperDigestMismatchMarker+`" >&2; exit 66`, `echo "`+helperDigestNoToolMarker+`" >&2; exit 66`),
		)
	}
	steps = append(steps, `exec "$h" `+args)
	return strings.Join(steps, "; ")
}

// Probe finds the host's platform and whether the helper is installed.
func Probe(ctx context.Context, s Transport) (Platform, error) {
	if err := ensureHelpers(ctx); err != nil {
		return Platform{}, err
	}
	st := storeFromContext(ctx)
	cmd := probeCommand(st.HelperVersion(), helperDigestsFor(st))
	out, err := s.Run(ctx, cmd, nil)
	if err != nil {
		return Platform{}, err
	}
	var p Platform
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case helperPresentMarker:
			p.Installed = true
			continue
		case helperDigestMismatchMarker:
			p.DigestMismatch = true
			continue
		case helperDigestNoToolMarker:
			return Platform{}, &UserError{
				Msg:  fmt.Sprintf("cannot check the %s helper's SHA-256 on the host: neither sha256sum nor shasum is installed", brand.Name),
				Hint: "Install coreutils (sha256sum) on the host, then try again.",
				Code: "digest_mismatch",
				Kind: KindFailed,
			}
		}
		f := strings.Fields(line)
		if len(f) == 2 && p.OS == "" {
			p.OS, p.Arch = platformOf(f[0], f[1])
		}
	}
	if p.OS == "" {
		return p, fmt.Errorf("could not read the host's platform from %+q", CleanLine(string(out)))
	}
	return p, nil
}

// platformOf reads the system and the machine that uname prints. A value
// that no helper is built for is kept to show in an error, cleaned and cut
// short, since it is the host's own text. The supported platforms are
// linux on amd64 and arm64 (Store.HostBinaries().For).
func platformOf(system, machine string) (goos, arch string) {
	goos = strings.ToLower(system)
	switch machine {
	case "x86_64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
	default:
		arch = api.CleanText(machine, 32)
	}
	if goos != "linux" && goos != "darwin" {
		goos = api.CleanText(goos, 32)
	}
	return goos, arch
}

// Install uploads the helper for p, and the shadow terminal when this build
// has one, checks each SHA-256 on the host, moves them into place, and prunes
// unused older helper versions. It never runs during a background reconnect.
func Install(ctx context.Context, s Transport, p Platform) error {
	return installHelper(ctx, s, p, true)
}

// InstallNoPrune uploads the helper for p, and the shadow terminal when this
// build has one, without pruning other installed helper versions. `host
// upgrade` uses this so a newer helper installed by another client stays.
func InstallNoPrune(ctx context.Context, s Transport, p Platform) error {
	return installHelper(ctx, s, p, false)
}

func installHelper(ctx context.Context, s Transport, p Platform, prune bool) error {
	st := storeFromContext(ctx)
	hb := st.HostBinaries()
	if !hb.Embedded() {
		hb.LoadCached(ctx, version.Version, st.CacheDir())
	}
	bin, ok := hb.For(p.OS, p.Arch)
	if !ok {
		return &UserError{
			Msg:  fmt.Sprintf("this build has no %s helper for %s/%s", brand.Name, p.OS, p.Arch),
			Hint: "Use a Linux host on amd64 or arm64, or run `just build` to embed the hostbinaries.",
			Code: "no_helper",
		}
	}
	files := []struct {
		name string
		data []byte
	}{{brand.VTBinary, nil}, {brand.HostBinary, bin}}
	if vt, ok := hb.VT(p.OS, p.Arch); ok {
		files[0].data = vt
	}
	ver := st.HelperVersion()
	for i, f := range files {
		if f.data == nil {
			continue
		}
		last := i == len(files)-1
		if err := upload(ctx, s, ver, f.name, f.data, last); err != nil {
			return err
		}
	}
	if prune {
		// Each install leaves the old versions behind. The new helper removes
		// those that nothing uses; a failure here never fails the install.
		_, _ = s.Run(ctx, RemoteHelper(ver)+" prune", nil)
	}
	return nil
}

// upload sends one file into the versioned helper folder. The helper itself
// goes last, because its presence is what marks the version as installed.
func upload(ctx context.Context, s Transport, ver, name string, data []byte, last bool) error {
	sum := sha256.Sum256(data)
	hexsum := hex.EncodeToString(sum[:])
	dir := fmt.Sprintf(`"$HOME/.local/share/%s/bin/%s"`, brand.Name, ver)
	steps := []string{
		"set -e", "umask 077", "d=" + dir, `mkdir -p "$d"`, `t="$d/.upload.$$"`,
		`trap 'rm -f "$t"' EXIT; trap 'rm -f "$t"; exit 130' INT; trap 'rm -f "$t"; exit 143' TERM; trap 'rm -f "$t"; exit 129' HUP`,
		`cat > "$t"`,
		sha256CheckShell(SingleQuotePOSIX(hexsum), `"$t"`, "", `echo "checksum mismatch" >&2; exit 3`, `echo "cannot check SHA-256: neither sha256sum nor shasum is installed" >&2; exit 3`),
		`chmod 755 "$t"`,
		fmt.Sprintf(`mv -f "$t" "$d/%s"`, name),
	}
	if last {
		steps = append(steps, fmt.Sprintf(`ln -sfn %q "$HOME/.local/share/%s/bin/current"`, ver, brand.Name))
	}
	steps = append(steps, "echo __INSTALLED__")
	out, err := s.Run(ctx, strings.Join(steps, "; "), bytes.NewReader(data))
	if err != nil {
		return err
	}
	if !strings.Contains(string(out), "__INSTALLED__") {
		return fmt.Errorf("the install of %s did not finish: %s", name, tailStderr(string(out)))
	}
	return nil
}
