package host

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestKVMVirtCheckHint(t *testing.T) {
	checks := kvmVirtCheck("linux", false, "")
	if len(checks) != 1 {
		t.Fatalf("len(checks) = %d, want 1: %+v", len(checks), checks)
	}
	if checks[0].OK || checks[0].ID != "kvm-virt" || checks[0].Fix != api.NoKVMVirtHint {
		t.Fatalf("check = %+v, want OK=false ID=kvm-virt Fix=%q", checks[0], api.NoKVMVirtHint)
	}

	if got := kvmVirtCheck("linux", true, ""); len(got) != 0 {
		t.Fatalf("with /dev/kvm present: got %+v, want empty", got)
	}
	if got := kvmVirtCheck("linux", false, "vmx"); len(got) != 0 {
		t.Fatalf("with vmx flag: got %+v, want empty", got)
	}
	if got := kvmVirtCheck("linux", false, "svm"); len(got) != 0 {
		t.Fatalf("with svm flag: got %+v, want empty", got)
	}
	if got := kvmVirtCheck("darwin", false, ""); len(got) != 0 {
		t.Fatalf("non-linux: got %+v, want empty", got)
	}
}
