package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestValidHostNameReserved(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"box", true},
		{"my-vps.01_a", true},
		{"auto", false},
		{"AUTO", false},
		{"Auto", false},
		{"-box", false},
		{"-", false},
		{"", false},
		{"bad name", false},
	}
	for _, tc := range cases {
		if got := ValidHostName(tc.name); got != tc.want {
			t.Errorf("ValidHostName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestResolveHostTable(t *testing.T) {
	ownA := Host{Name: "alpha", SSH: "dev@alpha"}
	ownB := Host{Name: "beta", SSH: "dev@beta"}
	sharedE2B := Host{Name: "sandbox", Machine: &Machine{Provider: "e2b", ID: "sbx-1"}}
	sharedLabel := Host{Name: "lab", SSH: "dev@lab", Labels: map[string]string{"tier": "shared"}}

	cases := []struct {
		name       string
		opts       ResolveHostOptions
		wantHost   string
		wantAuto   bool
		wantSource string
		wantKind   Kind
		wantCode   string
	}{
		{
			name: "explicit host wins over env, default and rule",
			opts: ResolveHostOptions{
				Arg:         "beta",
				RuleHost:    "alpha",
				EnvSet:      true,
				EnvDefault:  "alpha",
				Default:     "alpha",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantHost:   "beta",
			wantSource: "arg",
		},
		{
			name: "explicit shared host is allowed",
			opts: ResolveHostOptions{
				Arg:         "sandbox",
				Hosts:       []Host{ownA, sharedE2B},
				HostsLoaded: true,
			},
			wantHost:   "sandbox",
			wantSource: "arg",
		},
		{
			name: "explicit unknown host returns KindNotFound",
			opts: ResolveHostOptions{
				Arg:         "ghost",
				Hosts:       []Host{ownA},
				HostsLoaded: true,
			},
			wantKind: KindNotFound,
			wantCode: "host_not_found",
		},
		{
			name: "dash uses still-saved host of last attached session",
			opts: ResolveHostOptions{
				Arg:         "-",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
				LastSet:     true,
				Last:        &LastSession{Host: "beta", ID: "abcd2345"},
			},
			wantHost:   "beta",
			wantSource: "last",
		},
		{
			name: "dash with no last session returns KindNotFound",
			opts: ResolveHostOptions{
				Arg:         "-",
				Hosts:       []Host{ownA},
				HostsLoaded: true,
				LastSet:     true,
				Last:        nil,
			},
			wantKind: KindNotFound,
			wantCode: "no_last_session",
		},
		{
			name: "dash with forgotten host returns KindNotFound",
			opts: ResolveHostOptions{
				Arg:         "-",
				Hosts:       []Host{ownA},
				HostsLoaded: true,
				LastSet:     true,
				Last:        &LastSession{Host: "deleted-box", ID: "abcd2345"},
			},
			wantKind: KindNotFound,
			wantCode: "host_not_found",
		},
		{
			name: "auto resolves to Auto=true",
			opts: ResolveHostOptions{
				Arg:         "auto",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantAuto:   true,
			wantSource: "auto",
		},
		{
			name: "rule wins over env and default",
			opts: ResolveHostOptions{
				RuleHost:    "beta",
				RuleSource:  "rule for repo",
				EnvSet:      true,
				EnvDefault:  "alpha",
				Default:     "alpha",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantHost:   "beta",
			wantSource: "rule",
		},
		{
			name: "env overrides hosts.toml default",
			opts: ResolveHostOptions{
				EnvSet:      true,
				EnvDefault:  "beta",
				Default:     "alpha",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantHost:   "beta",
			wantSource: "env",
		},
		{
			name: "env pointing at shared host is refused with KindRefused",
			opts: ResolveHostOptions{
				EnvSet:      true,
				EnvDefault:  "lab",
				Hosts:       []Host{ownA, sharedLabel},
				HostsLoaded: true,
			},
			wantKind: KindRefused,
			wantCode: "shared_default",
		},
		{
			name: "env pointing at missing host returns KindNotFound",
			opts: ResolveHostOptions{
				EnvSet:      true,
				EnvDefault:  "ghost",
				Hosts:       []Host{ownA},
				HostsLoaded: true,
			},
			wantKind: KindNotFound,
			wantCode: "host_not_found",
		},
		{
			name: "hosts.toml default wins over multiple hosts",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Default:     "alpha",
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantHost:   "alpha",
			wantSource: "default",
		},
		{
			name: "hosts.toml default pointing at shared host is refused with KindRefused",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Default:     "sandbox",
				Hosts:       []Host{ownA, sharedE2B},
				HostsLoaded: true,
			},
			wantKind: KindRefused,
			wantCode: "shared_default",
		},
		{
			name: "hosts.toml default pointing at missing host returns KindNotFound",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Default:     "ghost",
				Hosts:       []Host{ownA},
				HostsLoaded: true,
			},
			wantKind: KindNotFound,
			wantCode: "host_not_found",
		},
		{
			name: "sole non-shared host wins even alongside a shared host",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Hosts:       []Host{ownA, sharedE2B, sharedLabel},
				HostsLoaded: true,
			},
			wantHost:   "alpha",
			wantSource: "only",
		},
		{
			name: "multiple non-shared hosts without default returns KindUsage",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Hosts:       []Host{ownA, ownB},
				HostsLoaded: true,
			},
			wantKind: KindUsage,
			wantCode: "no_default_host",
		},
		{
			name: "only shared hosts without default returns KindUsage",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Hosts:       []Host{sharedE2B},
				HostsLoaded: true,
			},
			wantKind: KindUsage,
			wantCode: "no_default_host",
		},
		{
			name: "no hosts saved returns KindFailed no_hosts",
			opts: ResolveHostOptions{
				EnvSet:      true,
				Hosts:       nil,
				HostsLoaded: true,
			},
			wantKind: KindFailed,
			wantCode: "no_hosts",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveHost(tc.opts)
			if tc.wantCode != "" {
				var ue *UserError
				if !errors.As(err, &ue) {
					t.Fatalf("err = %v, want *UserError code=%s", err, tc.wantCode)
				}
				if ue.Kind != tc.wantKind || ue.Code != tc.wantCode {
					t.Fatalf("err = {Kind:%v Code:%q Msg:%q}, want {Kind:%v Code:%q}", ue.Kind, ue.Code, ue.Msg, tc.wantKind, tc.wantCode)
				}
				if ue.Hint == "" {
					t.Fatalf("empty Hint on error %+v", ue)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Auto != tc.wantAuto || got.Host.Name != tc.wantHost || got.Source != tc.wantSource {
				t.Fatalf("got = %+v, want {Host:%q Auto:%v Source:%q}", got, tc.wantHost, tc.wantAuto, tc.wantSource)
			}
		})
	}
}

func TestSaveDefaultHostLifecycle(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(DefaultHostEnv(), "")
	ctx := context.Background()

	hosts := []Host{
		{Name: "alpha", SSH: "dev@alpha"},
		{Name: "beta", SSH: "dev@beta"},
		{Name: "shared", SSH: "dev@shared", Labels: map[string]string{"tier": "shared"}},
	}
	if err := SaveHosts(ctx, hosts); err != nil {
		t.Fatal(err)
	}

	// Shared host is refused as default with KindRefused.
	err := SaveDefaultHost(ctx, "shared")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindRefused || ue.Code != "shared_default" {
		t.Fatalf("SaveDefaultHost(shared) = %v, want KindRefused shared_default", err)
	}

	// Missing host returns KindNotFound.
	err = SaveDefaultHost(ctx, "ghost")
	if !errors.As(err, &ue) || ue.Kind != KindNotFound {
		t.Fatalf("SaveDefaultHost(ghost) = %v, want KindNotFound", err)
	}

	// Valid host persists in hosts.toml and survives SaveHost / SaveHosts.
	if err := SaveDefaultHost(ctx, "beta"); err != nil {
		t.Fatalf("SaveDefaultHost(beta): %v", err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "beta" {
		t.Fatalf("LoadDefaultHost() = %q, %v; want beta", got, err)
	}
	if err := SaveHost(ctx, Host{Name: "gamma", SSH: "dev@gamma"}); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "beta" {
		t.Fatalf("LoadDefaultHost() after SaveHost = %q, %v; want beta", got, err)
	}

	// EffectiveDefaultHost prefers DefaultHostEnv().
	t.Setenv(DefaultHostEnv(), "alpha")
	if val, src, err := EffectiveDefaultHost(); err != nil || val != "alpha" || src != "env" {
		t.Fatalf("EffectiveDefaultHost(env) = (%q, %q, %v)", val, src, err)
	}
	t.Setenv(DefaultHostEnv(), "")
	if val, src, err := EffectiveDefaultHost(); err != nil || val != "beta" || src != "config" {
		t.Fatalf("EffectiveDefaultHost(config) = (%q, %q, %v)", val, src, err)
	}

	// ForgetHostIfUnchanged clears default when forgetting the default host.
	beta, err := FindHost("beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := ForgetHostIfUnchanged(ctx, beta); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "" {
		t.Fatalf("LoadDefaultHost() after forget = %q, %v; want empty", got, err)
	}

	// Set and clear explicitly.
	if err := SaveDefaultHost(ctx, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := SaveDefaultHost(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "" {
		t.Fatalf("LoadDefaultHost() after clear = %q, %v; want empty", got, err)
	}
}

func TestRemovingHostClearsOrPreservesDefault(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(DefaultHostEnv(), "")
	ctx := context.Background()

	alpha := Host{Name: "alpha", SSH: "dev@alpha"}
	beta := Host{Name: "beta", SSH: "dev@beta"}
	gamma := Host{Name: "gamma", SSH: "dev@gamma"}
	if err := SaveHosts(ctx, []Host{alpha, beta, gamma}); err != nil {
		t.Fatal(err)
	}
	if err := SaveDefaultHost(ctx, "beta"); err != nil {
		t.Fatal(err)
	}

	// Removing a non-default host via ForgetHost preserves default.
	if err := ForgetHost(ctx, "gamma"); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "beta" {
		t.Fatalf("LoadDefaultHost() after ForgetHost(gamma) = %q, %v; want beta", got, err)
	}

	// Removing the default host via ForgetHost clears default.
	if err := ForgetHost(ctx, "beta"); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "" {
		t.Fatalf("LoadDefaultHost() after ForgetHost(beta) = %q, %v; want empty", got, err)
	}

	// Removing the default host via SaveHosts (used by the launcher) also clears default.
	if err := SaveHosts(ctx, []Host{alpha, beta}); err != nil {
		t.Fatal(err)
	}
	if err := SaveDefaultHost(ctx, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := SaveHosts(ctx, []Host{beta}); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadDefaultHost(); err != nil || got != "" {
		t.Fatalf("LoadDefaultHost() after SaveHosts without alpha = %q, %v; want empty", got, err)
	}
}

func TestResolveHostHintsDistinguishNewAndRun(t *testing.T) {
	hosts := []Host{{Name: "alpha", SSH: "a"}, {Name: "beta", SSH: "b"}}
	_, errNew := ResolveHost(ResolveHostOptions{Command: "new", Hosts: hosts, HostsLoaded: true, EnvSet: true})
	var ue *UserError
	if !errors.As(errNew, &ue) || !strings.Contains(ue.Hint, "new alpha") || !strings.Contains(ue.Hint, "host default alpha") {
		t.Fatalf("new hint = %+v", errNew)
	}
	_, errRun := ResolveHost(ResolveHostOptions{Command: "run", Agent: "claude", Hosts: hosts, HostsLoaded: true, EnvSet: true})
	if !errors.As(errRun, &ue) || !strings.Contains(ue.Hint, "run --host alpha claude") || !strings.Contains(ue.Hint, "host default alpha") {
		t.Fatalf("run hint = %+v", errRun)
	}
}
