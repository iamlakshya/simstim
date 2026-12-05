package engine

import (
	"testing"
	"time"
)

func TestSessionStartTimeout(t *testing.T) {
	for _, walled := range []string{"process", "gvisor", "microvm"} {
		if got := SessionStartTimeout(walled); got != 5*time.Minute {
			t.Errorf("SessionStartTimeout(%q) = %v, want 5m", walled, got)
		}
	}
	for _, unwalled := range []string{"", "none", "plain"} {
		if got := SessionStartTimeout(unwalled); got != 60*time.Second {
			t.Errorf("SessionStartTimeout(%q) = %v, want 60s", unwalled, got)
		}
	}
}
