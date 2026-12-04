package client

import (
	"slices"
	"testing"
)

func TestHostRedactionSecretNamesMatchesPerSessionProvider(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"PROVIDER_TOK": map[string]any{
				"run":      "echo prov",
				"on_hosts": []any{"e2b"},
			},
			"HOST_TOK": map[string]any{
				"run":      "echo host",
				"on_hosts": []any{"box"},
			},
			"GLOBAL_TOK": "echo global",
		},
	}

	e2bHost := Host{
		Name:    "e2b-sess1",
		Machine: &Machine{Provider: "e2b", Session: "abcd1234"},
	}
	gotE2B := hostRedactionSecretNames(s, e2bHost, nil)
	wantE2B := []string{"PROVIDER_TOK"}
	if !slices.Equal(gotE2B, wantE2B) {
		t.Fatalf("hostRedactionSecretNames(e2b) = %v, want %v", gotE2B, wantE2B)
	}

	regularHost := Host{Name: "box"}
	gotBox := hostRedactionSecretNames(s, regularHost, nil)
	wantBox := []string{"GLOBAL_TOK", "HOST_TOK"}
	if !slices.Equal(gotBox, wantBox) {
		t.Fatalf("hostRedactionSecretNames(box) = %v, want %v", gotBox, wantBox)
	}
}
