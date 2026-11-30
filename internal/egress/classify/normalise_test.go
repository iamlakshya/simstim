package classify

import (
	"strings"
	"testing"
)

func TestStep1NormaliseHost(t *testing.T) {
	t.Parallel()

	info, err := NormaliseHost("API.Example.COM.")
	if err != nil {
		t.Fatalf("NormaliseHost valid: %v", err)
	}
	if info.ASCII != "api.example.com" || info.Registrable != "example.com" || info.IsIP {
		t.Fatalf("unexpected HostInfo: %+v", info)
	}

	idn, err := NormaliseHost("bücher.example")
	if err != nil {
		t.Fatalf("NormaliseHost IDN: %v", err)
	}
	if !strings.HasPrefix(idn.ASCII, "xn--") || !idn.IsIDN {
		t.Fatalf("expected Punycode IDN, got %+v", idn)
	}

	ipInfo, err := NormaliseHost("[2001:db8::1]")
	if err != nil {
		t.Fatalf("NormaliseHost IPv6: %v", err)
	}
	if !ipInfo.IsIP || ipInfo.ASCII != "2001:db8::1" {
		t.Fatalf("unexpected IPv6 HostInfo: %+v", ipInfo)
	}

	bad := []string{
		"",
		"   ",
		"api.example.com\x00evil.com",
		"api..example.com",
		".example.com",
		"example.com..",
		"api example.com",
		"api\nexample.com",
		strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 20) + ".com",
	}
	for _, raw := range bad {
		if _, err := NormaliseHost(raw); err == nil {
			t.Errorf("NormaliseHost(%q) unexpectedly succeeded", raw)
		}
	}
}
