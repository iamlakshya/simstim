package classify

import "testing"

func TestCheckDNSTunnel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		host     string
		wantDeny bool
	}{
		{"hex tunnel", "4a6f686e446f655365637265744b657931323334.exfil.example.net", true},
		{"long high entropy", "mzxw6ytboi2gezdgnbvgy3tqojqwy3tpeb2w64tqn5zgk4tt.exfil.example.org", true},
		{"multi-label tunnel", "a9f8e7d6c5b4a392817069.k8m7n6p5q4r3s2t1u0v9w8.exfil.example.com", true},
		{"benign subdomain", "api.v2.service.example.com", false},
		{"registrable only", "example.com", false},
		{"ip literal", "203.0.113.10", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := NormaliseHost(tc.host)
			if err != nil {
				t.Fatalf("NormaliseHost(%q): %v", tc.host, err)
			}
			_, denied := checkDNSTunnel(info)
			if denied != tc.wantDeny {
				t.Fatalf("checkDNSTunnel(%q) = %v, want %v", tc.host, denied, tc.wantDeny)
			}
		})
	}
}
