package client

import (
	"context"
	"errors"
	"testing"
)

func TestSSHClickURLFromConfig(t *testing.T) {
	cases := []struct {
		name string
		vals map[string][]string
		want string
	}{
		{
			name: "default port omitted",
			vals: map[string][]string{"hostname": {"my-vps.example.com"}, "user": {"me"}, "port": {"22"}},
			want: "ssh://me@my-vps.example.com",
		},
		{
			name: "custom port",
			vals: map[string][]string{"hostname": {"my-vps.example.com"}, "user": {"me"}, "port": {"2222"}},
			want: "ssh://me@my-vps.example.com:2222",
		},
		{
			name: "ipv6 default port",
			vals: map[string][]string{"hostname": {"2001:db8::2"}, "user": {"me"}, "port": {"22"}},
			want: "ssh://me@[2001:db8::2]",
		},
		{
			name: "ipv6 custom port",
			vals: map[string][]string{"hostname": {"2001:db8::1"}, "user": {"me"}, "port": {"2222"}},
			want: "ssh://me@[2001:db8::1]:2222",
		},
		{
			name: "ipv4 default port",
			vals: map[string][]string{"hostname": {"203.0.113.10"}, "user": {"admin"}},
			want: "ssh://admin@203.0.113.10",
		},
		{
			name: "no user",
			vals: map[string][]string{"hostname": {"my-vps.example.com"}},
			want: "ssh://my-vps.example.com",
		},
		{
			name: "loopback v4 skipped",
			vals: map[string][]string{"hostname": {"127.0.0.1"}, "user": {"me"}, "port": {"60022"}},
			want: "",
		},
		{
			name: "loopback v6 skipped",
			vals: map[string][]string{"hostname": {"::1"}, "user": {"me"}},
			want: "",
		},
		{
			name: "localhost skipped",
			vals: map[string][]string{"hostname": {"localhost"}, "user": {"me"}},
			want: "",
		},
		{
			name: "subdomain localhost skipped",
			vals: map[string][]string{"hostname": {"vm.localhost."}, "user": {"me"}},
			want: "",
		},
		{
			name: "unspecified skipped",
			vals: map[string][]string{"hostname": {"0.0.0.0"}, "user": {"me"}},
			want: "",
		},
		{
			name: "v4-mapped loopback skipped",
			vals: map[string][]string{"hostname": {"::ffff:127.0.0.1"}, "user": {"me"}},
			want: "",
		},
		{
			name: "empty hostname",
			vals: map[string][]string{"user": {"me"}},
			want: "",
		},
	}
	for _, tc := range cases {
		if got := SSHClickURLFromConfig(tc.vals); got != tc.want {
			t.Errorf("%s: SSHClickURLFromConfig = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSSHClickURLSkipsNonSSHHosts(t *testing.T) {
	if got := SSHClickURL(context.Background(), Host{Name: "empty"}); got != "" {
		t.Errorf("empty SSH host = %q, want empty", got)
	}
	e2b := Host{Name: "sand", SSH: "sand", Machine: &Machine{Provider: "e2b", ID: "sbx"}}
	if got := SSHClickURL(context.Background(), e2b); got != "" {
		t.Errorf("e2b host = %q, want empty", got)
	}
}

func TestCheckAlertGrantClickURL(t *testing.T) {
	untrusted := Host{Name: "lab", Trusted: false}
	trusted := Host{Name: "own", Trusted: true}

	// An ssh:// click URI carries only a username, not a credential.
	plainSSH := AlertsConfig{Destinations: []AlertDestination{
		{Type: "ntfy", URL: "https://ntfy.example.com/topic", Click: "ssh://me@my-vps:2222"},
	}}
	if err := CheckAlertGrant(untrusted, plainSSH, false); err != nil {
		t.Fatalf("ssh click on untrusted = %v, want nil", err)
	}

	// Passwords or secret query params in click are refused on untrusted hosts.
	for _, click := range []string{
		"ssh://me:pw@my-vps",
		"https://example.com/open?token=abc",
	} {
		cfg := AlertsConfig{Destinations: []AlertDestination{
			{Type: "ntfy", URL: "https://ntfy.example.com/topic", Click: click},
		}}
		var ue *UserError
		if err := CheckAlertGrant(untrusted, cfg, false); !errors.As(err, &ue) || ue.Code != "grant_refused" {
			t.Errorf("CheckAlertGrant(untrusted, click=%q) = %#v, want grant_refused", click, err)
		}
		if err := CheckAlertGrant(trusted, cfg, false); err != nil {
			t.Errorf("CheckAlertGrant(trusted, click=%q) = %v, want nil", click, err)
		}
	}
}
