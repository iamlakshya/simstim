package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestHostShowOmitsSessionCountAndWarnsOnFailedProbes(t *testing.T) {
	h := client.Host{Name: "box", SSH: "dev@box"}
	st := hostShowState{
		reachable:     true,
		info:          &client.HostInfo{OS: "linux", Arch: "amd64", Distro: "Ubuntu 24.04", Version: "1.0.0"},
		sessionsKnown: false,
		sessionsErr:   errors.New("sessions rpc failed"),
		runtimeErr:    errors.New("runtime rpc failed"),
	}

	// JSON mode omits session_count when session listing failed and emits warning lines.
	var out, errOut bytes.Buffer
	ios := &IOStreams{Out: &out, ErrOut: &errOut}
	cmd := &cobra.Command{Use: "show"}
	var asJSON bool
	addJSON(cmd, &asJSON)
	asJSON = true
	_ = cmd.Flags().Set("json", "true")
	attachIO(cmd, ios)
	if err := renderHostShow(cmd, h, st, true); err != nil {
		t.Fatalf("renderHostShow(--json): %v", err)
	}
	var got schema.HostShow
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal HostShow: %v\n%s", err, out.String())
	}
	if got.SessionCount != nil {
		t.Fatalf("HostShow.SessionCount = %d, want nil when sessions probe failed", *got.SessionCount)
	}
	if !strings.Contains(errOut.String(), `"sessions_failed"`) || !strings.Contains(errOut.String(), `"runtime_status_failed"`) {
		t.Fatalf("expected JSON probe warnings on stderr, got:\n%s", errOut.String())
	}

	// Text mode surfaces warnings on stderr too.
	out.Reset()
	errOut.Reset()
	cmdText := &cobra.Command{Use: "show"}
	attachIO(cmdText, ios)
	if err := renderHostShow(cmdText, h, st, false); err != nil {
		t.Fatalf("renderHostShow(text): %v", err)
	}
	if !strings.Contains(errOut.String(), "could not list sessions on box") || !strings.Contains(errOut.String(), "could not inspect runtime files on box") {
		t.Fatalf("expected text warnings on stderr, got:\n%s", errOut.String())
	}
}

func TestAppendHostHealthReportPreservesCachedAdvisoryWhenSessionsFail(t *testing.T) {
	store := client.NewStore(client.Roots{
		CacheDir: filepath.Join(t.TempDir(), "cache"),
	})
	adv := api.Health{
		ID:       "advisory",
		Severity: api.HealthWarn,
		Text:     "running sessions exposed to known advisories: app (CVE-2099-0001)",
		Try:      "end the exposed sessions when idle and start new ones",
	}
	store.SaveHostHealth("box", nil, []api.Health{adv})

	ctx := client.WithStore(context.Background(), store)
	info := &client.HostInfo{OS: "linux", Arch: "amd64"}
	_ = appendHostHealthReport(ctx, nil, client.Host{Name: "box"}, info, nil, nil, errors.New("sessions failed"), false)

	found := false
	for _, h := range info.Health {
		if h.ID == "advisory" {
			found = true
		}
	}
	if !found {
		t.Fatalf("appendHostHealthReport dropped cached advisory on sessions error: %+v", info.Health)
	}
	cached := store.LoadHealthCache()["box"].Health
	foundCached := false
	for _, h := range cached {
		if h.ID == "advisory" {
			foundCached = true
		}
	}
	if !foundCached {
		t.Fatalf("health cache lost advisory after sessions error: %+v", cached)
	}
}

func TestHostFixesJSONReplacesHostPlaceholderOnFailure(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"doctor.fix"}
	tr.Answers = map[string]any{
		api.OpDoctorFix: []api.Fix{{
			ID:      "linger",
			Problem: "linger is off",
			Action:  "enable linger",
			Command: "ssh <host> sudo loginctl enable-linger $USER",
			Error:   "sudo password required",
		}},
	}
	h := client.Host{
		Name:    "box",
		SSH:     "dev@real-host",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	ctx := context.Background()
	conn, err := client.Dial(ctx, h, false)
	if err != nil {
		t.Fatalf("Dial fake host: %v", err)
	}
	defer conn.Close()

	err = hostFixesJSON(ctx, conn, h, client.HostInfo{})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "fix_failed" {
		t.Fatalf("hostFixesJSON = %v, want fix_failed UserError", err)
	}
	data := string(ue.Data)
	if strings.Contains(data, "<host>") {
		t.Fatalf("fix_failed data left literal <host> placeholder: %s", data)
	}
	if !strings.Contains(data, "ssh dev@real-host sudo loginctl enable-linger $USER") {
		t.Fatalf("fix_failed data missing substituted host target: %s", data)
	}
}

func TestPkgInstallCommandDistros(t *testing.T) {
	cases := []struct {
		distro string
		pkgs   []string
		want   string
	}{
		{"Ubuntu 24.04 LTS", []string{"acl", "uidmap"}, "sudo apt install acl uidmap"},
		{"Debian GNU/Linux 12", []string{"acl"}, "sudo apt install acl"},
		{"Fedora Linux 41", []string{"acl", "uidmap"}, "sudo dnf install -y acl shadow-utils"},
		{"Amazon Linux 2023", []string{"acl", "uidmap"}, "sudo dnf install -y acl shadow-utils"},
		{"Alpine Linux 3.21", []string{"acl", "uidmap"}, "sudo apk add acl shadow-uidmap"},
		{"Arch Linux", []string{"acl", "uidmap"}, "sudo pacman -S acl shadow"},
		{"openSUSE Tumbleweed", []string{"acl", "uidmap"}, "sudo zypper install -y acl shadow-utils"},
	}
	for _, tc := range cases {
		if got := pkgInstallCommand(tc.distro, tc.pkgs...); got != tc.want {
			t.Errorf("pkgInstallCommand(%q, %v) = %q, want %q", tc.distro, tc.pkgs, got, tc.want)
		}
	}
}
