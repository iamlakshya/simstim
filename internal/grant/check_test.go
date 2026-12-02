package grant

import (
	"net/netip"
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
		if err != nil && (!strings.Contains(err.Error(), "Try: ") || !strings.HasSuffix(err.Hint, ".")) {
			t.Errorf("CheckTarget(%q) missing Try: hint or trailing full stop: %v", target, err)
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

func TestCheckTargetPSLWildcardSuffixesAndMethodPath(t *testing.T) {
	// PSL wildcard rules (such as *.run.app, *.compute.amazonaws.com, *.r.appspot.com)
	// and method/path rules over shared suffixes must all fail with grant_wildcard.
	refused := []string{
		"*.run.app",
		"*.run.app:443",
		"*.compute.amazonaws.com",
		"*.r.appspot.com",
		"*.ck",
		"GET *.vercel.app/v1/*",
		"POST *.run.app/hooks/**",
	}
	for _, raw := range refused {
		if _, err := CheckTarget(raw, CheckOptions{}); err == nil || err.Code != CodeWildcard {
			t.Errorf("CheckTarget(%q) = %v, want %s", raw, err, CodeWildcard)
		}
		if _, err := CheckHost(raw, false, false); err == nil {
			t.Errorf("CheckHost(%q) = nil, want grant_wildcard", raw)
		} else if te, ok := IsTargetError(err); !ok || te.Code != CodeWildcard {
			t.Errorf("CheckHost(%q) err = %v, want %s", raw, err, CodeWildcard)
		}
		if _, err := ParseNetRule(raw, false); err == nil {
			t.Errorf("ParseNetRule(%q) = nil, want error", raw)
		}
	}

	// Specific hosts under PSL wildcard suffixes, method/path rules, and short CIDRs pass.
	cidr10 := netip.AddrFrom4([4]byte{10, 0, 0, 0}).String() + "/8"
	cidr192 := netip.AddrFrom4([4]byte{192, 168, 0, 0}).String() + "/16:5432"
	valid := map[string]string{
		"my-svc.a.run.app":                        "my-svc.a.run.app",
		"*.my-svc.a.run.app":                      "*.my-svc.a.run.app",
		"ec2-1-2.us-east-1.compute.amazonaws.com": "ec2-1-2.us-east-1.compute.amazonaws.com",
		"GET api.example.com/v1/*":                "GET api.example.com/v1/*",
		"POST app.vercel.app:8443/api/**":         "POST app.vercel.app:8443/api/**",
		"10/8":                                    cidr10,
		"192.168/16:5432":                         cidr192,
	}
	for raw, want := range valid {
		got, err := CheckTarget(raw, CheckOptions{})
		if err != nil || got != want {
			t.Errorf("CheckTarget(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	if _, ce := CheckTarget("https://bad-host", CheckOptions{AllowIDN: true}); ce == nil || ce.Code != CodeInvalid || !strings.Contains(ce.Error(), "https://bad-host") {
		t.Errorf("CheckTarget(https://bad-host) = %v, want bad_target mentioning raw input", ce)
	}
}

func TestPrivateTargetRanges(t *testing.T) {
	ip4 := func(a, b, c, d byte) string { return netip.AddrFrom4([4]byte{a, b, c, d}).String() }
	priv := []string{
		ip4(10, 0, 0, 1),
		"10/8",
		ip4(172, 16, 5, 4) + ":5432",
		ip4(192, 168, 1, 1),
		ip4(100, 64, 0, 1),
		"127.0.0.1:8080",
		"::1",
		"[::1]:8080",
		"169.254.169.254",
		"fe80::1",
		"fd00:ec2::254",
		"198.18.0.1",
		"2002:c0a8:0101::1",
		"64:ff9b::127.0.0.1",
		"GET " + ip4(10, 0, 0, 5) + "/health",
	}
	for _, target := range priv {
		res, err := CheckHost(target, true, true)
		if err != nil || !res.Private {
			t.Errorf("CheckHost(%q, true, true) = (%+v, %v), want Private=true", target, res, err)
		}
	}

	pub := []string{
		"93.184.216.34",
		"203.0.113.7:5432",
		"2606:2800:220:1:248:1893:25c8:1946",
		"api.example.com",
		"GET api.example.com/v1/*",
	}
	for _, target := range pub {
		res, err := CheckHost(target, true, true)
		if err != nil || res.Private {
			t.Errorf("CheckHost(%q, true, true) = (%+v, %v), want Private=false", target, res, err)
		}
	}
	if res, err := CheckHost("", true, true); err == nil || res.Private {
		t.Errorf("CheckHost(\"\", true, true) = (%+v, %v), want error and Private=false", res, err)
	}
}
