package egress

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestDenyHintsPOSIXShellQuoting(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/my $(id) 's'",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Path containing command substitution, backticks and single quotes must be
	// POSIX single-quoted (never Go double-quoted) and --in must quote session.
	hint := eng.denyMethodHint("api.github.com", 443, "POST", "/repos/a/$(whoami)/`id`/o'b", "blocked")
	wantGrant := `'POST api.github.com/repos/a/$(whoami)/` + "`id`" + `/o'\''b'`
	wantSess := `'devbox/my $(id) '\''s'\'''`
	if !strings.Contains(hint, brand.Name+" policy allow "+wantGrant+" --in "+wantSess) {
		t.Fatalf("denyMethodHint = %q, want POSIX single-quoted command containing %q and %q", hint, wantGrant, wantSess)
	}
	if strings.Contains(hint, `"POST `) {
		t.Fatalf("denyMethodHint used Go double quotes instead of POSIX single quotes: %q", hint)
	}

	// Class hint uses POSIX single quotes for wildcard argument and session.
	classHint := eng.denyClassHint("registry.npmjs.org", 443, "POST", "/pkg", "registry")
	wantClass := `'POST registry.npmjs.org/*'`
	if !strings.Contains(classHint, brand.Name+" policy allow "+wantClass+" --in "+wantSess) {
		t.Fatalf("denyClassHint = %q, want %q and %q", classHint, wantClass, wantSess)
	}

	// DenyHint quotes unsafe session and IPv6 host:port targets.
	denyHint := eng.DenyHint("2001:db8::1", 8443)
	if !strings.Contains(denyHint, brand.Name+" policy allow '[2001:db8::1]:8443' --in "+wantSess) {
		t.Fatalf("DenyHint(ipv6) = %q, want single-quoted target and session", denyHint)
	}

	// Push door hint quotes repo path with shell metacharacters and session.
	sdec := eng.CheckServiceRequest("github.com", 443, "POST", "/acme/$(id)/git-receive-pack", nil)
	if sdec.Allowed {
		t.Fatalf("expected ungranted push to be refused")
	}
	if !strings.Contains(sdec.Why, brand.Name+" policy allow push 'github.com/acme/$(id)' --in "+wantSess) {
		t.Fatalf("push hint = %q, want POSIX single-quoted repo and session", sdec.Why)
	}

	// Plain safe tokens stay unquoted for readability.
	plainEng, err := NewEngine(Config{Session: "box/s1", Sandbox: SandboxConfig{Preset: PresetLocked}})
	if err != nil {
		t.Fatalf("NewEngine plain: %v", err)
	}
	plainHint := plainEng.DenyHint("example.com", 443)
	if want := brand.Name + " policy allow example.com --in box/s1"; !strings.Contains(plainHint, want) {
		t.Fatalf("plain DenyHint = %q, want %q", plainHint, want)
	}
}
