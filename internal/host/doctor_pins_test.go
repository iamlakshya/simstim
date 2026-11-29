package host

import (
	"strings"
	"testing"
	"time"
)

func TestRuntimePinChecks(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	checks := RuntimePinChecks(now)
	if len(checks) < 4 {
		t.Fatalf("RuntimePinChecks returned %d checks, want at least 4: %+v", len(checks), checks)
	}
	wantSubstrings := []string{
		"cloud-hypervisor 55.0: 10 days old, fixes until 2027-02-11",
		"firecracker 1.18.0: 20 days old, fixes until 2027-05-09",
		"guest 6.18.62: 12 days old",
		"runsc release-20261123.1: 6 days old",
	}
	for _, want := range wantSubstrings {
		found := false
		for _, c := range checks {
			if c.Name == "runtime pin" && c.OK && strings.Contains(c.Detail, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("RuntimePinChecks missing %q; got %+v", want, checks)
		}
	}

	// Past cloud-hypervisor EOL marks its check not OK with an upgrade Fix.
	future := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	futureChecks := RuntimePinChecks(future)
	sawPastEOL := false
	for _, c := range futureChecks {
		if strings.Contains(c.Detail, "cloud-hypervisor") && !c.OK && strings.Contains(c.Detail, "past end of support") && c.Fix != "" {
			sawPastEOL = true
		}
	}
	if !sawPastEOL {
		t.Fatalf("expected past-EOL cloud-hypervisor check in %+v", futureChecks)
	}
}
