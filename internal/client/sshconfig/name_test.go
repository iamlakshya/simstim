package sshconfig

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestParseTarget(t *testing.T) {
	sess, host, err := ParseTarget("auth-fix.my-vps." + brand.Name)
	if err != nil || sess != "auth-fix" || host != "my-vps" {
		t.Fatalf("got (%q, %q, %v)", sess, host, err)
	}
	bad := []string{
		"bad",
		"a.b.other",
		"Auth.box." + brand.Name,
		"a$b.box." + brand.Name,
		"a;id.box." + brand.Name,
		"a.b.c." + brand.Name,
		".box." + brand.Name,
	}
	for _, b := range bad {
		if _, _, err := ParseTarget(b); err == nil {
			t.Errorf("ParseTarget(%q) succeeded, want error", b)
		}
	}
	got, err := TargetHost("abcd2345", "my-vps")
	if err != nil || got != "abcd2345.my-vps."+brand.Name {
		t.Fatalf("TargetHost = (%q, %v)", got, err)
	}
	if _, err := TargetHost("Bad_ID", "my-vps"); err == nil {
		t.Error("TargetHost accepted invalid session label")
	}
	if _, err := TargetHost("abcd2345", "My_Box"); err == nil {
		t.Error("TargetHost accepted invalid host label")
	}
}
