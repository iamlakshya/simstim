package grant

import (
	"strings"
	"testing"
)

func TestCheckTargetWildcardAndIDN(t *testing.T) {
	// Shared/public suffixes must be refused for allow rules (grant_wildcard).
	for _, target := range []string{"*.com", "*.co.uk", "*.vercel.app", "*.github.io", "*.appspot.com:443"} {
		_, err := CheckTarget(target, CheckOptions{})
		if err == nil || err.Code != CodeWildcard {
			t.Errorf("CheckTarget(%q) = %v, want %s", target, err, CodeWildcard)
		}
		if err != nil && !strings.Contains(err.Error(), "Try: ") {
			t.Errorf("CheckTarget(%q) missing Try: hint: %v", target, err)
		}
	}

	// Specific host under shared suffix passes.
	got, err := CheckTarget("myapp.vercel.app", CheckOptions{})
	if err != nil || got != "myapp.vercel.app" {
		t.Errorf("CheckTarget(myapp.vercel.app) = %q, %v", got, err)
	}

	// Subdomain wildcard under a private domain passes.
	got, err = CheckTarget("*.internal.example.com:8443", CheckOptions{})
	if err != nil || got != "*.internal.example.com:8443" {
		t.Errorf("CheckTarget(*.internal.example.com:8443) = %q, %v", got, err)
	}

	// Deny rules may use shared-suffix wildcards.
	got, err = CheckTarget("*.vercel.app", CheckOptions{IsDeny: true})
	if err != nil || got != "*.vercel.app" {
		t.Errorf("CheckTarget(deny *.vercel.app) = %q, %v", got, err)
	}

	// Homograph / IDN with Cyrillic 'і' (U+0456) is refused without --idn and names xn-- form.
	cyrillic := "g\u0456thub.com"
	_, err = CheckTarget(cyrillic, CheckOptions{})
	if err == nil || err.Code != CodeIDN {
		t.Fatalf("CheckTarget(%q) = %v, want %s", cyrillic, err, CodeIDN)
	}
	if !strings.Contains(err.Msg, "xn--") || !strings.Contains(err.Hint, "--idn") {
		t.Errorf("grant_idn error = %+v, want xn-- form and --idn hint", err)
	}

	// With --idn, CheckTarget succeeds and returns canonical ASCII Punycode.
	got, err = CheckTarget(cyrillic+":443", CheckOptions{AllowIDN: true})
	if err != nil {
		t.Fatalf("CheckTarget(%q, AllowIDN) err = %v", cyrillic, err)
	}
	if !strings.HasPrefix(got, "xn--") || !strings.HasSuffix(got, ":443") {
		t.Errorf("CheckTarget(%q, AllowIDN) = %q, want xn--...:443", cyrillic, got)
	}
}

func TestFormatHostAndDisplayParts(t *testing.T) {
	dh := FormatHost("api.v2.example.co.uk")
	if dh.ASCII != "api.v2.example.co.uk" || dh.Registrable != "example.co.uk" || dh.Prefix != "api.v2." || dh.IsIDN {
		t.Errorf("FormatHost(api.v2.example.co.uk) = %+v", dh)
	}

	prefix, bold, portSuffix, asciiNote := FormatDisplayParts("api.example.com", 443)
	if prefix != "api." || bold != "example.com" || portSuffix != ":443" || asciiNote != "" {
		t.Errorf("FormatDisplayParts(api.example.com, 443) = %q %q %q %q", prefix, bold, portSuffix, asciiNote)
	}

	// IDN in Punycode form exposes both Unicode and ASCII xn-- note.
	idnASCII := "xn--bcher-kva.example"
	prefix, bold, portSuffix, asciiNote = FormatDisplayParts(idnASCII, 443)
	if !strings.Contains(bold, "bücher") || asciiNote != idnASCII || portSuffix != ":443" || prefix != "" {
		t.Errorf("FormatDisplayParts(%q) = prefix=%q bold=%q port=%q ascii=%q", idnASCII, prefix, bold, portSuffix, asciiNote)
	}

	// Subdomain of an IDN host preserves prefix and ASCII note.
	subIDN := "api.xn--bcher-kva.example"
	prefix, bold, _, asciiNote = FormatDisplayParts(subIDN, 443)
	if prefix != "api." || !strings.Contains(bold, "bücher") || asciiNote != subIDN {
		t.Errorf("FormatDisplayParts(%q) = prefix=%q bold=%q ascii=%q", subIDN, prefix, bold, asciiNote)
	}
}
