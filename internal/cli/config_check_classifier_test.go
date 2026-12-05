package cli

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestConfigCheckClassifierValidation(t *testing.T) {
	hosttest.New(t)

	// Valid config with unknown = "classify" and model judge.
	valid := `
[sandbox]
preset = "locked"

[network]
unknown = "classify"

[classifier]
judge = "model"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b"
unsure = "ask"
max_scope = "once"
timeout = "5s"
rate = 20
rdap = false
`
	writeConfigFiles(t, valid, "")
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 {
		t.Fatalf("config check valid exited %d\nstdout=%s\nstderr=%s", code, out, errOut)
	}

	// Invalid classifier fields must be flagged with actionable findings.
	invalid := `
[network]
unknown = "classify"

[classifier]
judge = "bogus"
endpoint = "http://api.anthropic.com/v1/messages"
unsure = "maybe"
max_scope = "all"
timeout = "99h"
rate = 9999
`
	writeConfigFiles(t, invalid, "")
	out, errOut, code = runConfigCheckMain(t, "config", "check")
	if code == 0 {
		t.Fatalf("expected non-zero exit on invalid [classifier], got 0\nstdout=%s\nstderr=%s", out, errOut)
	}
	combined := out + "\n" + errOut
	for _, want := range []string{"classifier.judge", "classifier.unsure", "classifier.max_scope", "classifier.timeout", "classifier.rate", "https"} {
		if !strings.Contains(combined, want) {
			t.Errorf("config check output missing %q:\n%s", want, combined)
		}
	}

	// Profile and repo layers overriding network.unknown = "classify" and judge = "model"
	// while inheriting global [classifier] endpoint and model must pass config check.
	inherited := `
[classifier]
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b"

[profiles.work.network]
unknown = "classify"

[profiles.work.classifier]
judge = "model"

[repos."github.com/acme/app".network]
unknown = "classify"

[repos."github.com/acme/app".classifier]
judge = "model"
key = "JUDGE_KEY"

[secrets]
JUDGE_KEY = "echo test-key"
`
	writeConfigFiles(t, inherited, "")
	out, errOut, code = runConfigCheckMain(t, "config", "check")
	if code != 0 {
		t.Fatalf("config check inherited profile/repo classifier exited %d\nstdout=%s\nstderr=%s", code, out, errOut)
	}
}
