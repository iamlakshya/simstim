//go:build !unix

package none

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestNoneStubRefusesNonUnix(t *testing.T) {
	p := (Driver{}).Probe(context.Background())
	if p.OK || p.Driver != DriverName || p.Reason == "" {
		t.Fatalf("Probe() = %+v, want OK=false with reason", p)
	}
	sb := NewSandbox(Spec{SessionID: "win12345"})
	if _, err := sb.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Start() = %v, want error with Try:", err)
	}
	if err := sb.Freeze(context.Background()); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Freeze() = %v, want error with Try:", err)
	}
	if ex := sb.Wait(); ex.Code == 0 || ex.Err == nil {
		t.Fatalf("Wait() = %+v, want non-zero error exit", ex)
	}
	if err := sb.Stop(context.Background(), time.Second); err != nil {
		t.Fatalf("Stop() = %v", err)
	}
	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill() = %v", err)
	}
	if err := sb.Thaw(); err != nil {
		t.Fatalf("Thaw() = %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy() = %v", err)
	}
}
