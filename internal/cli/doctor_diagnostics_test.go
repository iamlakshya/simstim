package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

var checkIDRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func TestDoctorCheckIDs(t *testing.T) {
	newTestHost(t)
	writeSettings(t, "[secrets]\nMY_API_KEY = \"echo ok\"\n")

	t.Run("local doctor --json", func(t *testing.T) {
		raw := okJSON(t, "doctor", "--json")
		if err := schema.Validate("doctor", []byte(raw)); err != nil {
			t.Fatalf("doctor --json schema validation failed: %v\n%s", err, raw)
		}
		var doc schema.DoctorResult
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, c := range doc.Checks {
			if c.ID == "" || !checkIDRE.MatchString(c.ID) {
				t.Errorf("local check %q has invalid id %q", c.Name, c.ID)
			}
			if seen[c.ID] {
				t.Errorf("duplicate local check id %q", c.ID)
			}
			seen[c.ID] = true
		}
		for _, want := range []string{"ssh", "config-toml", "hosts-toml", "secret-my-api-key"} {
			if !seen[want] {
				t.Errorf("local doctor --json missing check id %q (got %v)", want, seen)
			}
		}
	})

	t.Run("host doctor --json", func(t *testing.T) {
		raw := okJSON(t, "host", "doctor", "box", "--json")
		if err := schema.Validate("host_doctor", []byte(raw)); err != nil {
			t.Fatalf("host doctor --json schema validation failed: %v\n%s", err, raw)
		}
		var doc schema.HostDoctorResult
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Checks) == 0 {
			t.Fatal("host doctor --json returned no checks")
		}
		seen := map[string]bool{}
		for _, c := range doc.Checks {
			if c.ID == "" || !checkIDRE.MatchString(c.ID) {
				t.Errorf("host check %q has invalid id %q", c.Name, c.ID)
			}
			if seen[c.ID] {
				t.Errorf("duplicate host check id %q", c.ID)
			}
			seen[c.ID] = true
		}
		for _, want := range []string{"systemd-user-manager", "runtime-folder", "runtime-pin-cloud-hypervisor"} {
			if !seen[want] {
				t.Errorf("host doctor --json missing check id %q (got %v)", want, seen)
			}
		}
	})

	t.Run("legacy host helper checks without id still get stable ids", func(t *testing.T) {
		mapped := mapChecks([]api.Check{
			{Name: "systemd user manager", OK: true},
			{Name: "runtime pin", OK: true, Detail: "cloud-hypervisor 55.0: 10 days old"},
			{Name: "advisory", OK: false, Detail: "running sessions match known advisories: app (ADV-1)"},
		})
		want := []string{"systemd-user-manager", "runtime-pin-cloud-hypervisor", "session-advisory"}
		for i, w := range want {
			if mapped[i].ID != w {
				t.Errorf("mapped[%d].ID = %q, want %q", i, mapped[i].ID, w)
			}
		}
	})
}

func TestDoctorFormatMarkdown(t *testing.T) {
	t.Run("local only", func(t *testing.T) {
		newTestHost(t)
		out, errOut, err := runApart(t, "doctor", "--format", "markdown")
		if err != nil {
			t.Fatalf("doctor --format markdown: %v\nstderr:\n%s", err, errOut)
		}
		for _, want := range []string{"### Diagnostics", "- **Version:**", "#### Local doctor", "`ssh`", "`config-toml`", "`hosts-toml`"} {
			if !strings.Contains(out, want) {
				t.Errorf("markdown missing %q:\n%s", want, out)
			}
		}
		if !strings.Contains(errOut, "Nothing was uploaded") {
			t.Errorf("stderr missing no-upload notice:\n%s", errOut)
		}
	})

	t.Run("with host redacts private values", func(t *testing.T) {
		aliceHome := "/home" + "/alice_dev"
		_, tr := withFake(t, nil)
		tr.Features = []string{"agents.check", "doctor.fix"}
		tr.Answers = map[string]any{
			"doctor": api.HostInfo{
				Hostname: "secret-prod-01.corp.example",
				User:     "alice_dev",
				Distro:   "Debian GNU/Linux 13",
				OS:       "linux",
				Arch:     "amd64",
				Kernel:   "6.12.0",
				CPUs:     4,
				MemTotal: 8 << 30,
				DiskFree: 40 << 30,
				Version:  "0.2.0",
				Agents:   map[string]string{"claude": aliceHome + "/.local/bin/claude"},
				Checks: []api.Check{
					{ID: "systemd-user-manager", Name: "systemd user manager", OK: true, Detail: "ok for alice_dev at 203.0.113.42"},
					{ID: "ghostty-terminfo", Name: "Ghostty terminfo", OK: false, Detail: "missing on secret-prod-01.corp.example", Fix: "mail alice@corp.example"},
				},
				Walls: []api.WallProbe{
					{Driver: "bwrap", Level: api.LevelProcess, OK: true, Version: "0.10.0"},
				},
				KernelBugs: []api.KernelBugResult{
					{ID: "CVE-2024-1086", Status: api.KernelBugMitigated, Detail: "mitigated on 6.12.0"},
				},
			},
			"agents.check": []api.AgentCheck{
				{Kind: "claude", Title: "Claude Code", Support: "first-class", Installed: true, Path: aliceHome + "/.local/bin/claude", Login: api.LoginYes},
			},
		}
		if err := client.SaveHosts(t.Context(), []client.Host{{
			Name:    "secret-prod-box",
			Machine: &client.Machine{Provider: "fake", ID: "fake-secret-prod"},
		}}); err != nil {
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"doctor", "--format", "markdown", "--host", "secret-prod-box"},
			{"host", "doctor", "secret-prod-box", "--format", "markdown"},
		} {
			out, errOut, err := runApart(t, args...)
			if err != nil {
				t.Fatalf("%v: %v\nstderr:\n%s", args, err, errOut)
			}
			for _, want := range []string{
				"### Diagnostics",
				"#### Local doctor",
				"#### Host doctor (`<host-",
				"`systemd-user-manager`",
				"`ghostty-terminfo`",
				"Sandboxes:",
				"`process` (bwrap): available (0.10.0)",
				"Kernel advisories:",
				"`CVE-2024-1086` (mitigated)",
				"Agents:",
				"`claude` (Claude Code): installed, login yes",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("%v missing %q:\n%s", args, want, out)
				}
			}
			for _, secret := range []string{"secret-prod-box", "secret-prod-01", "alice_dev", "203.0.113.42", "alice@corp.example"} {
				if strings.Contains(out, secret) {
					t.Errorf("%v leaked %q:\n%s", args, secret, out)
				}
			}
			if !strings.Contains(errOut, "Redacted ") || !strings.Contains(errOut, "Nothing was uploaded") {
				t.Errorf("%v stderr unexpected:\n%s", args, errOut)
			}
		}
	})

	t.Run("unreachable host still prints redacted markdown", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Fail("doctor", &proto.Error{
			Code:    "bad_request",
			Message: "cannot reach down-prod-host (203.0.113.99) as alice_dev",
			Hint:    "check network",
		})
		if err := client.SaveHosts(t.Context(), []client.Host{{
			Name:    "down-prod-host",
			Machine: &client.Machine{Provider: "fake", ID: "fake-down-prod"},
		}}); err != nil {
			t.Fatal(err)
		}

		out, errOut, err := runApart(t, "doctor", "--format", "markdown", "--host", "down-prod-host")
		if err != nil {
			t.Fatalf("unreachable host markdown failed: %v\nstderr:\n%s", err, errOut)
		}
		if !strings.Contains(out, "- **Error:** cannot reach <host-") {
			t.Errorf("expected redacted host error in markdown:\n%s", out)
		}
		for _, secret := range []string{"down-prod-host", "203.0.113.99"} {
			if strings.Contains(out, secret) {
				t.Errorf("unreachable host markdown leaked %q:\n%s", secret, out)
			}
		}
		if !strings.Contains(errOut, "The host did not answer") {
			t.Errorf("stderr missing unreachable note:\n%s", errOut)
		}
	})

	t.Run("flag validation and conflicts", func(t *testing.T) {
		newTestHost(t)
		if got, code := lineErr(t, "doctor", "--format", "xml"); code != 2 || !strings.Contains(got, `not supported`) {
			t.Errorf("bad format = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "doctor", "--format", "markdown", "--json"); code != 2 || !strings.Contains(got, "cannot go together") {
			t.Errorf("markdown + json = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "doctor", "--format", "markdown", "--fix"); code != 2 || !strings.Contains(got, "cannot go together") {
			t.Errorf("markdown + fix = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "doctor", "--host", "box"); code != 2 || !strings.Contains(got, "--format markdown") {
			t.Errorf("doctor --host without markdown = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "doctor", "--format", "markdown", "--host", "no-such-host"); code != 3 || !strings.Contains(got, `no host named "no-such-host"`) {
			t.Errorf("unknown host = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "host", "doctor", "box", "--format", "markdown", "--json"); code != 2 || !strings.Contains(got, "cannot go together") {
			t.Errorf("host doctor markdown + json = exit %d:\n%s", code, got)
		}
		if got, code := lineErr(t, "host", "doctor", "box", "--format", "markdown", "--fix"); code != 2 || !strings.Contains(got, "cannot go together") {
			t.Errorf("host doctor markdown + fix = exit %d:\n%s", code, got)
		}
		// Existing subcommand suggestion still works on doctor.
		if got, code := lineErr(t, "doctor", "termnal"); code != 2 || !strings.Contains(got, `Did you mean "terminal"?`) {
			t.Errorf("doctor termnal = exit %d:\n%s", code, got)
		}
	})
}

func TestFlightRecorderOnUnexpectedError(t *testing.T) {
	t.Run("printed on KindFailed with Try last and cleaned", func(t *testing.T) {
		origin := diag.Now()
		recent := []diag.Record{
			{T: origin, Cat: diag.CatNet, Ev: "dial", Text: "host=box", Dur: int64(5 * time.Millisecond)},
			{T: origin + int64(10*time.Millisecond), Cat: diag.CatNet, Ev: "request", Op: "doctor", Dur: int64(3 * time.Millisecond), Reason: "boom\x1b[31m"},
		}
		var b bytes.Buffer
		code := finish(&b, errors.New("unexpected internal failure"), nil, false, false, false, recent)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		out := b.String()
		if bytes.ContainsAny(b.Bytes(), "\x1b") {
			t.Errorf("control sequence leaked to stderr: %q", out)
		}
		errIdx := strings.Index(out, "Error: unexpected internal failure")
		recIdx := strings.Index(out, "Recent debug records:")
		tryIdx := strings.Index(out, "Try: "+brand.Name+" debug bundle")
		if errIdx < 0 || recIdx < 0 || tryIdx < 0 || errIdx >= recIdx || recIdx >= tryIdx {
			t.Fatalf("unexpected section order (err=%d rec=%d try=%d):\n%s", errIdx, recIdx, tryIdx, out)
		}
		for _, want := range []string{"+0.000s", "dial host=box", "+0.010s", "request op=doctor", "reason=boom[31m"} {
			if !strings.Contains(out, want) {
				t.Errorf("stderr missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("not printed on non-failed kinds or with --json", func(t *testing.T) {
		recent := []diag.Record{{T: diag.Now(), Cat: diag.CatNet, Ev: "dial", Text: "host=box"}}
		for _, err := range []error{
			&client.UserError{Msg: "no host named \"bx\"", Hint: brand.Name + " host ls", Code: "host_not_found", Kind: client.KindNotFound},
			&client.UserError{Msg: "bad flag", Hint: brand.Name + " --help", Code: "bad_value", Kind: client.KindUsage},
			&client.UserError{Msg: "cancelled", Hint: brand.Name + " ls", Code: "cancelled", Kind: client.KindCancelled},
		} {
			var b bytes.Buffer
			finish(&b, err, nil, false, false, false, recent)
			if strings.Contains(b.String(), "Recent debug records:") {
				t.Errorf("non-failed error printed flight records:\n%s", b.String())
			}
		}
		var jb bytes.Buffer
		finish(&jb, errors.New("boom"), nil, false, false, true, recent)
		if strings.Contains(jb.String(), "Recent debug records:") || !json.Valid(jb.Bytes()) {
			t.Errorf("--json error corrupted by flight records: %q", jb.String())
		}
	})

	t.Run("Main captures dial and RPC flight records on real host failure", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Fail("doctor", &proto.Error{
			Code:    "bad_request",
			Message: "bridge exploded",
			Hint:    brand.Name + " host doctor flaky",
		})
		if err := client.SaveHosts(t.Context(), []client.Host{{
			Name:    "flaky",
			Machine: &client.Machine{Provider: "fake", ID: "fake-flaky"},
		}}); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "doctor", "flaky")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errOut)
		}
		for _, want := range []string{"Error: bridge exploded.", "Recent debug records:", "dial host=flaky", "request op=doctor", "Try:"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("mainRun stderr missing %q:\n%s", want, errOut)
			}
		}
		// With --json, stderr must remain a single valid JSON line.
		_, jsonErr, jcode := mainRun(t, "host", "doctor", "flaky", "--json")
		if jcode != 1 || !json.Valid([]byte(jsonErr)) || strings.Contains(jsonErr, "Recent debug records:") {
			t.Errorf("mainRun --json stderr = (exit %d) %q", jcode, jsonErr)
		}
	})
}
