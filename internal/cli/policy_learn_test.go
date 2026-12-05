package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestBrokenConfigTomlLSSendsNoLayers(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	h1.addSandbox(t, "def2", "work", []api.Layer{{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "open"}}}, 0)

	// Mark box as having pending layers AND corrupt config.toml.
	if err := client.MarkPolicyPending([]string{"box"}, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.SettingsPath(), []byte("[network\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, errOut, code := mainRun(t, "ls")
	if code != 0 {
		t.Fatalf("ls with broken config.toml exited %d: %q", code, errOut)
	}
	if !strings.Contains(errOut, "config.toml") {
		t.Errorf("ls with broken config.toml missing warning on stderr: %q", errOut)
	}
	if h1.replaceOps != 0 {
		t.Fatalf("ls with broken config.toml sent %d policy.replace ops, want 0", h1.replaceOps)
	}
}

func TestPolicyLearnSelectionDryRunNoInputAndPolicyEdit(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	writeConfigFiles(t, "[sandbox]\npreset = \"locked\"\n[network]\nunknown = \"allow\"\n", "")
	s, _ := client.LoadSettingsRawStrict()
	layers, _, _, _ := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
	sb := h1.addSandbox(t, "ghi2", "learn-sess", layers, 0)

	// Seed audit log entries: allow-unknown (3), classifier judge (2), held grant (1), and normal preset/deny (ignored).
	mkEv := func(ev egress.AuditEvent) api.PolicyLogEntry {
		b, _ := json.Marshal(ev)
		return api.PolicyLogEntry{Time: time.Now().UTC().Format(time.RFC3339), Event: "egress", Door: "net", Session: "ghi2", Detail: string(b)}
	}
	sb.logs = []api.PolicyLogEntry{
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "judge.second.example", Port: 443, Decision: "allow", Rule: "classify:judge"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "judge.second.example", Port: 443, Decision: "allow", Rule: "classifier:model"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "held.third.example", Port: 8443, Decision: "allow", Rule: "grant:held.third.example:8443"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "ignored.preset.example", Port: 443, Decision: "allow", Rule: "preset:balanced"}),
		mkEv(egress.AuditEvent{Kind: "net", Host: "denied.example", Port: 443, Decision: "deny", Rule: "unknown:deny"}),
	}

	// 1. --dry-run prints the 3 proposed hosts with counts and writes nothing.
	out, _, code := mainRun(t, "policy", "learn", "box/learn-sess", "--all", "--dry-run")
	if code != 0 {
		t.Fatalf("policy learn --dry-run failed: code=%d out=%q", code, out)
	}
	for _, want := range []string{"api.first.example", "3 flows", "judge.second.example", "2 flows", "held.third.example:8443", "1 flow"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy learn --dry-run missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ignored.preset.example") || strings.Contains(out, "denied.example") {
		t.Errorf("policy learn proposed non-learned host:\n%s", out)
	}

	// 2. --no-input without -y or --dry-run fails with exit 4 naming -y.
	if got, code := lineErr(t, "policy", "learn", "box/learn-sess", "--all", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy learn --no-input: code=%d out=%q", code, got)
	}

	// 3. Interactive pick on a pseudo-terminal selects ONLY the chosen rules (1 and 3, skipping 2).
	term := hosttest.NewTerminal(t, 80, 12)
	done := make(chan []learnedRule, 1)
	errCh := make(chan error, 1)
	props := extractLearnedRules(sb.logs)
	go func() {
		p := &prompter{in: term.TTY, out: term.TTY, on: true}
		sel, err := pickLearnedRulesWith(context.Background(), p, props, false)
		if err != nil {
			errCh <- err
			return
		}
		done <- sel
	}()
	term.WaitFor("Pick rules to write")
	term.Type("1,3\r")
	select {
	case err := <-errCh:
		t.Fatalf("interactive learn prompt error: %v", err)
	case sel := <-done:
		if len(sel) != 2 || sel[0].Target != "api.first.example" || sel[1].Target != "held.third.example:8443" {
			t.Fatalf("interactive pick = %+v, want [api.first.example, held.third.example:8443]", sel)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interactive learn prompt timed out")
	}

	// 4. -y writes all 3 rules to config.toml and pushes live to box/learn-sess.
	_, errOut, code := mainRun(t, "policy", "learn", "box/learn-sess", "--all", "-y")
	if code != 0 || !strings.Contains(errOut, "Wrote 3 rules") {
		t.Fatalf("policy learn -y: code=%d err=%q", code, errOut)
	}
	rawCfg, _ := os.ReadFile(client.SettingsPath())
	for _, want := range []string{"api.first.example", "judge.second.example", "held.third.example:8443"} {
		if !strings.Contains(string(rawCfg), want) {
			t.Errorf("config.toml missing learned rule %q:\n%s", want, rawCfg)
		}
	}

	// 5. policy edit opens $EDITOR, runs config check, and previews policy apply --dry-run.
	edScript := filepath.Join(t.TempDir(), "fake-editor")
	clienttest.WriteScript(t, edScript, "#!/bin/sh\nawk '/^\\[network\\]$/ { print; print \"deny = [\\\"edited-in-editor.example\\\"]\"; next } { print }' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", edScript)
	editOut, editErr, code := mainRun(t, "policy", "edit", "--all")
	if code != 0 {
		t.Fatalf("policy edit --all failed: code=%d out=%q err=%q", code, editOut, editErr)
	}
	if !strings.Contains(editOut, "edited-in-editor.example") || !strings.Contains(editErr, "Dry run") {
		t.Errorf("policy edit output missing dry-run preview: out=%q err=%q", editOut, editErr)
	}

	// 6. commitAndPushLearnedPolicyRules writes the whole batch atomically: a
	// [lock] denial, invalid target, or cancelled context on a multi-rule batch
	// leaves config.toml completely unchanged (no partial writes).
	const lockCfg = "[lock.network]\ndeny = [\"locked-late.example\"]\n"
	writeConfigFiles(t, lockCfg, "")
	if _, _, _, err := commitAndPushLearnedPolicyRules(
		context.Background(),
		client.DefaultStore(),
		resolvedLayer{kind: "all"},
		[]learnedRule{{Target: "first-ok.example"}, {Target: "locked-late.example"}},
	); err == nil {
		t.Fatal("commitAndPushLearnedPolicyRules ignored [lock] added on disk")
	}
	if raw, _ := os.ReadFile(client.SettingsPath()); string(raw) != lockCfg {
		t.Fatalf("locked multi-rule batch partially wrote config.toml:\n%s", raw)
	}
	if _, _, _, err := commitAndPushLearnedPolicyRules(
		context.Background(),
		client.DefaultStore(),
		resolvedLayer{kind: "all"},
		[]learnedRule{{Target: "first-ok.example"}, {Target: "bad host!"}},
	); err == nil {
		t.Fatal("commitAndPushLearnedPolicyRules accepted invalid target in multi-rule batch")
	}
	if raw, _ := os.ReadFile(client.SettingsPath()); string(raw) != lockCfg {
		t.Fatalf("invalid multi-rule batch partially wrote config.toml:\n%s", raw)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := commitAndPushLearnedPolicyRules(
		cctx,
		client.DefaultStore(),
		resolvedLayer{kind: "all"},
		[]learnedRule{{Target: "first-ok.example"}, {Target: "second-ok.example"}},
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled commitAndPushLearnedPolicyRules err = %v, want context.Canceled", err)
	}
	if raw, _ := os.ReadFile(client.SettingsPath()); string(raw) != lockCfg {
		t.Fatalf("cancelled multi-rule batch modified config.toml:\n%s", raw)
	}

	// 7. finishPolicyFilePush preserves independent persistence errors even when Failed is non-empty,
	// and does not promise "will apply at next contact" when pending state could not be saved.
	var textOut, textErr bytes.Buffer
	cmdText := RootWithIO(&IOStreams{Out: &textOut, ErrOut: &textErr})
	pushRes := client.PolicyPushResult{
		Failed:    []client.PolicyPushFailure{{Host: "a", Session: "w1", Error: "sandbox rejected"}},
		Unreached: []string{"b"},
	}
	persistErr := errors.New("record pending policy state: permission denied")
	err := finishPolicyFilePush(cmdText, false, pushRes, persistErr, map[string]any{"v": 1}, "Allowed example.com.")
	if err == nil || !strings.Contains(err.Error(), "record pending policy state") {
		t.Fatalf("finishPolicyFilePush(text) err = %v, want persistence error", err)
	}
	if strings.Contains(textErr.String(), "will apply at next contact") || !strings.Contains(textErr.String(), "pending retry state could not be saved") {
		t.Fatalf("finishPolicyFilePush(text) stderr = %q, want pending-save failure notice", textErr.String())
	}
	var jsonOut, jsonErr bytes.Buffer
	cmdJSON := RootWithIO(&IOStreams{Out: &jsonOut, ErrOut: &jsonErr})
	jerr := finishPolicyFilePush(cmdJSON, true, pushRes, persistErr, map[string]any{"v": 1}, "Allowed example.com.")
	if jerr == nil || !strings.Contains(jerr.Error(), "record pending policy state") || jsonOut.Len() != 0 {
		t.Fatalf("finishPolicyFilePush(json) = (err=%v, out=%q), want persistence error and empty stdout", jerr, jsonOut.String())
	}
}
