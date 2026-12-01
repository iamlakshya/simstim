package sigstoretest

import (
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

func TestNewAuthorityMarshalsValidTrustedRoot(t *testing.T) {
	auth := NewAuthority(t)
	tr, err := root.NewTrustedRootFromJSON(auth.TrustedRootJSON)
	if err != nil {
		t.Fatalf("NewTrustedRootFromJSON: %v", err)
	}
	if len(tr.FulcioCertificateAuthorities()) == 0 {
		t.Fatal("trusted root has no Fulcio CA")
	}
	if len(tr.TimestampingAuthorities()) == 0 {
		t.Fatal("trusted root has no TSA")
	}
	if len(tr.RekorLogs()) == 0 {
		t.Fatal("trusted root has no Rekor logs")
	}
}
