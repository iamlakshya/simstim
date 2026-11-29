package tui

import (
	"testing"
	"time"
)

func TestNewSessionTimeout(t *testing.T) {
	for _, walled := range []string{"process", "gvisor", "microvm"} {
		if got := newSessionTimeout(walled); got != 5*time.Minute {
			t.Errorf("newSessionTimeout(%q) = %v, want 5m", walled, got)
		}
	}
	for _, unwalled := range []string{"", "none", "plain"} {
		if got := newSessionTimeout(unwalled); got != 60*time.Second {
			t.Errorf("newSessionTimeout(%q) = %v, want 60s", unwalled, got)
		}
	}
}
