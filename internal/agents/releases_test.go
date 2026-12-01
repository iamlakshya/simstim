package agents

import (
	"encoding/base64"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPinnedReleasesAreValid(t *testing.T) {
	// Decision 0061: first-class agents (claude, codex), plus opencode, gemini,
	// amp, goose, copilot, droid and kimi carry pinned, verified releases for
	// linux/amd64 and arm64.
	table, err := LoadTable()
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	wantPinned := []string{"claude", "codex", "opencode", "gemini", "amp", "goose", "copilot", "droid", "kimi"}
	for _, kind := range wantPinned {
		a, ok := Find(kind)
		if !ok {
			t.Fatalf("agent %q missing from table", kind)
		}
		if a.Release == nil {
			t.Fatalf("agent %q has nil Release", kind)
		}
	}

	for _, a := range table {
		if a.Release == nil {
			continue
		}
		r := a.Release
		if strings.TrimSpace(r.Version) == "" {
			t.Errorf("%s: empty Release.Version", a.Kind)
		}
		if r.BinaryName("") == "" || !slices.Contains(a.Binaries, r.BinaryName("")) {
			t.Errorf("%s: Release.Binary %q must be in agent Binaries %v", a.Kind, r.Binary, a.Binaries)
		}
		switch r.Format {
		case ReleaseBinary, ReleaseTarGz, ReleaseNPM:
		default:
			t.Errorf("%s: unsupported Release.Format %q", a.Kind, r.Format)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			asset, ok := r.AssetFor("linux", arch)
			if !ok {
				t.Errorf("%s: missing pinned release asset for linux/%s", a.Kind, arch)
				continue
			}
			validateReleaseAsset(t, a.Kind, arch, r.Format, asset)
		}
	}

	hexes := PinnedSHA256Hexes()
	if len(hexes) < 17 {
		t.Errorf("PinnedSHA256Hexes() = %d digests, want at least 17", len(hexes))
	}
}

func validateReleaseAsset(t *testing.T, kind, arch string, format ReleaseFormat, asset ReleaseAsset) {
	t.Helper()
	u, err := url.Parse(asset.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		t.Errorf("%s (%s): URL %q must be HTTPS", kind, arch, asset.URL)
	}
	if len(asset.SHA256) != 64 || strings.ToLower(asset.SHA256) != asset.SHA256 {
		t.Errorf("%s (%s): SHA256 %q must be 64 lowercase hex chars", kind, arch, asset.SHA256)
	} else if _, err := hex.DecodeString(asset.SHA256); err != nil {
		t.Errorf("%s (%s): invalid SHA256 hex %q: %v", kind, arch, asset.SHA256, err)
	}
	if asset.Size <= 0 {
		t.Errorf("%s (%s): Size = %d, want > 0", kind, arch, asset.Size)
	}
	if format == ReleaseTarGz && strings.TrimSpace(asset.ArchiveMember) == "" {
		t.Errorf("%s (%s): tar.gz release missing ArchiveMember", kind, arch)
	}
	if format == ReleaseNPM {
		if strings.TrimSpace(asset.Entrypoint) == "" {
			t.Errorf("%s (%s): npm release missing Entrypoint", kind, arch)
		}
		if !strings.HasPrefix(asset.Integrity, "sha512-") {
			t.Errorf("%s (%s): npm release missing sha512 SRI integrity (%q)", kind, arch, asset.Integrity)
		}
	}
	if asset.Integrity != "" {
		b64, ok := strings.CutPrefix(asset.Integrity, "sha512-")
		if !ok {
			t.Errorf("%s (%s): integrity %q must use sha512-", kind, arch, asset.Integrity)
		} else if raw, err := base64.StdEncoding.DecodeString(b64); err != nil || len(raw) != 64 {
			t.Errorf("%s (%s): invalid sha512 base64 integrity %q (len=%d, err=%v)", kind, arch, asset.Integrity, len(raw), err)
		}
	}
}

func TestNoInitFunctionsInAgents(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s declares func init(); decode embedded data lazily instead", file)
			}
		}
	}
}

func TestLoadTableFromTOMLErrors(t *testing.T) {
	base := builtinTable()
	cases := []struct {
		name string
		toml string
		want string
	}{
		{"invalid_toml", `version = [broken`, "decode"},
		{"bad_version", "version = 2\n", "unsupported version 2"},
		{"duplicate_kind", "version = 1\n[[agent]]\nkind = \"claude\"\n[[agent]]\nkind = \"claude\"\n", "duplicate agent"},
		{"unknown_kind", "version = 1\n[[agent]]\nkind = \"ghost\"\n", "unknown agent kind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTableFromTOML(base, []byte(tc.toml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadTableFromTOML(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestAllAndFindReturnDefensiveCopies(t *testing.T) {
	all := All()
	if len(all) == 0 {
		t.Fatal("All() returned empty slice")
	}
	origKind := all[0].Kind
	origEgress := all[0].Egress[0]
	origVer := all[0].Release.Version
	origUpstream := all[0].ModelGateway.Upstream

	// Mutate slice element, nested slices, maps and pointers returned by All().
	all[0].Kind = "corrupted"
	all[0].Egress[0] = "evil.example"
	all[0].Release.Version = "0.0.0-mutated"
	all[0].Release.Platforms["linux/amd64"] = ReleaseAsset{URL: "https://evil.example"}
	all[0].ModelGateway.Upstream = "https://evil.example"
	all[0].SandboxEnv["DISABLE_AUTOUPDATER"] = "0"
	all[0].Setup.LoginFiles[0] = "~/evil"

	claude, ok := Find("claude")
	if !ok {
		t.Fatal("Find(claude) failed after mutating All()")
	}
	if claude.Kind != origKind || claude.Egress[0] != origEgress || claude.Release.Version != origVer || claude.ModelGateway.Upstream != origUpstream {
		t.Fatalf("cached table mutated through All(): %+v", claude)
	}
	if claude.SandboxEnv["DISABLE_AUTOUPDATER"] != "1" {
		t.Fatalf("SandboxEnv mutated through All(): %v", claude.SandboxEnv)
	}
	if claude.Setup.LoginFiles[0] == "~/evil" {
		t.Fatalf("Setup.LoginFiles mutated through All(): %v", claude.Setup.LoginFiles)
	}

	// Mutate copies returned by Find, FindGatewayForHost, FindSubscriptionGatewayBySecret and FindSecretBindingAnywhere.
	claude.Egress[0] = "find-mutated"
	if _, gw, ok := FindGatewayForHost("api.anthropic.com"); ok {
		gw.Upstream = "https://gw-mutated.example"
	}
	if _, sg, ok := FindSubscriptionGatewayBySecret("CODEX_AUTH_JSON"); ok {
		sg.Upstream = "https://sub-mutated.example"
	}
	if _, sb, ok := FindSecretBindingAnywhere("ANTHROPIC_API_KEY"); ok {
		sb.Hosts[0] = "secret-mutated.example"
	}

	fresh, _ := Find("claude")
	if fresh.Egress[0] != origEgress || fresh.ModelGateway.Upstream != origUpstream {
		t.Fatalf("Find/FindGatewayForHost mutated cached claude: %+v", fresh)
	}
	if _, sb, _ := FindSecretBindingAnywhere("ANTHROPIC_API_KEY"); sb.Hosts[0] != "api.anthropic.com" {
		t.Fatalf("FindSecretBindingAnywhere mutated cached secret hosts: %v", sb.Hosts)
	}
	if _, sg, _ := FindSubscriptionGatewayBySecret("CODEX_AUTH_JSON"); sg.Upstream != "https://chatgpt.com" {
		t.Fatalf("FindSubscriptionGatewayBySecret mutated cached subscription gateway: %+v", sg)
	}
}
