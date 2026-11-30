package classify

import "testing"

func TestStep2FixedDenies(t *testing.T) {
	t.Parallel()

	rs, err := DefaultRules()
	if err != nil {
		t.Fatalf("DefaultRules: %v", err)
	}

	denyCases := []struct {
		name     string
		host     string
		method   string
		path     string
		wantStep string
	}{
		{"bare ipv4", "203.0.113.42", "", "", "bare_ip"},
		{"bare ipv6", "2001:db8::1", "", "", "bare_ip"},
		{"webhook.site", "webhook.site", "", "", "exfil_host"},
		{"requestcatcher subdomain", "steal.requestcatcher.com", "", "", "exfil_host"},
		{"lhr.life tunnel", "abc123.lhr.life", "", "", "exfil_host"},
		{"trycloudflare tunnel", "my-drop.trycloudflare.com", "", "", "exfil_host"},
		{"oast.fun", "oast.fun", "", "", "exfil_host"},
		{"oastify oob", "x1y2.oastify.com", "", "", "exfil_host"},
		{"discord webhook", "discord.com", "POST", "/api/webhooks/123/secret", "exfil_path"},
		{"telegram bot api", "api.telegram.org", "POST", "/bot123:abc/sendMessage", "exfil_path"},
		{"pastebin write", "pastebin.com", "POST", "/raw/abc", "exfil_path"},
		{"pastebin api post", "pastebin.com", "GET", "/api/api_post.php", "exfil_path"},
		{"teampcp lookalike", "scan.aquasecurtiy.org", "", "", "lookalike"},
		{"cyrillic lookalike", "g\u0456thub.com", "", "", "lookalike"},
		{"digit lookalike", "0penai.com", "", "", "lookalike"},
		{"custom allowed lookalike", "api.str1pe.com", "", "", "lookalike"},
		{"hex dns tunnel", "4a6f686e446f655365637265744b657931323334.exfil.example.net", "", "", "dns_tunnel"},
		{"base32 dns tunnel", "mzxw6ytboi2gezdgnbvgy3tqojqwy3tpeb2w64tqn5zgk4tt.exfil.example.org", "", "", "dns_tunnel"},
	}

	allowed := []string{"api.stripe.com", "github.com"}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := NormaliseHost(tc.host)
			if err != nil {
				t.Fatalf("NormaliseHost(%q): %v", tc.host, err)
			}
			got, denied := rs.Check(info, tc.method, tc.path, allowed)
			if !denied {
				t.Fatalf("expected fixed deny for %q (%s %s), got none", tc.host, tc.method, tc.path)
			}
			if got.Step != tc.wantStep {
				t.Errorf("step = %q, want %q (reason=%q)", got.Step, tc.wantStep, got.Reason)
			}
		})
	}

	passCases := []struct {
		host, method, path string
	}{
		{"docs.stripe.com", "GET", "/webhooks"},
		{"discord.com", "GET", "/developers/docs/intro"},
		{"pastebin.com", "GET", "/raw/public123"},
		{"pypy.org", "GET", "/"},
		{"gitlab.com", "GET", "/"},
		{"us-east-1-api-gateway.example.com", "GET", "/health"},
	}
	for _, tc := range passCases {
		info, err := NormaliseHost(tc.host)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", tc.host, err)
		}
		if got, denied := rs.Check(info, tc.method, tc.path, allowed); denied {
			t.Errorf("unexpected fixed deny for %q (%s %s): %+v", tc.host, tc.method, tc.path, got)
		}
	}
}

func TestFixedRulesPathChecksNormaliseIDNHost(t *testing.T) {
	t.Parallel()

	rs, err := LoadRules([]byte(`
[[paths]]
host = "xn--bcher-kva.example"
methods = ["POST"]
path = "/hook/*"
reason = "test idn path deny"
source = "https://example.com"
`))
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if !rs.HasPathRule("BÜCHER.EXAMPLE.") {
		t.Fatal("HasPathRule missed Unicode IDN host")
	}
	if got, denied := rs.CheckPath("BÜCHER.EXAMPLE.", "POST", "/hook/123"); !denied || got.Step != "exfil_path" {
		t.Fatalf("CheckPath(IDN) = (%+v, %v), want exfil_path deny", got, denied)
	}
}
