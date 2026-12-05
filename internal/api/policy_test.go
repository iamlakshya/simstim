package api

import (
	"testing"
	"time"
)

func TestParseNetworkHoldSettings(t *testing.T) {
	if got, err := ParseNetworkUnknown(""); err != nil || got != "" {
		t.Errorf("ParseNetworkUnknown('') = %q, %v", got, err)
	}
	for _, valid := range []string{"ask", "deny", "allow"} {
		if got, err := ParseNetworkUnknown(valid); err != nil || got != valid {
			t.Errorf("ParseNetworkUnknown(%q) = %q, %v", valid, got, err)
		}
	}
	if _, err := ParseNetworkUnknown("block"); err == nil {
		t.Error("ParseNetworkUnknown('block') succeeded, want error")
	}

	if d, canon, err := ParseNetworkHold(""); err != nil || d != 20*time.Second || canon != "20s" {
		t.Errorf("ParseNetworkHold('') = %v, %q, %v", d, canon, err)
	}
	if d, canon, err := ParseNetworkHold("5s"); err != nil || d != 5*time.Second || canon != "5s" {
		t.Errorf("ParseNetworkHold('5s') = %v, %q, %v", d, canon, err)
	}
	for _, bad := range []string{"0s", "500ms", "10m", "never", "-5s"} {
		if _, _, err := ParseNetworkHold(bad); err == nil {
			t.Errorf("ParseNetworkHold(%q) succeeded, want error", bad)
		}
	}

	if d, canon, err := ParseNetworkAskOpen(""); err != nil || d != 5*time.Minute || canon != "5m" {
		t.Errorf("ParseNetworkAskOpen('') = %v, %q, %v", d, canon, err)
	}
	if d, canon, err := ParseNetworkAskOpen("30s"); err != nil || d != 30*time.Second || canon != "30s" {
		t.Errorf("ParseNetworkAskOpen('30s') = %v, %q, %v", d, canon, err)
	}
	for _, bad := range []string{"0s", "500ms", "48h", "forever"} {
		if _, _, err := ParseNetworkAskOpen(bad); err == nil {
			t.Errorf("ParseNetworkAskOpen(%q) succeeded, want error", bad)
		}
	}
}
