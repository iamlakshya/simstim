package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/egress"
)

func TestPolicyDenyAll10Sandboxes3HostsWithin2sAndClosesStream(t *testing.T) {
	// Echo TCP server representing x.example.com:9000.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	echoPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	h1, h2, h3 := newLiveTestHost("h1"), newLiveTestHost("h2"), newLiveTestHost("h3")
	registerMultiLiveHosts(t, h1, h2, h3)

	// Write initial open config.toml so hashes match before policy deny --all.
	writeConfigFiles(t, "[sandbox]\npreset = \"open\"\n[network]\nunknown = \"allow\"\n", "")
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict: %v", err)
	}

	var allSandboxes []*liveTestSandbox
	counts := []struct {
		h      *liveTestHost
		prefix string
		n      int
	}{{h1, "aaa", 4}, {h2, "bbb", 3}, {h3, "ccc", 3}}
	for _, tc := range counts {
		ch := &client.Host{Name: tc.h.name}
		layers, _, _, err := client.BuildConfigLayers(s, ch, "", "", nil)
		if err != nil {
			t.Fatalf("BuildConfigLayers: %v", err)
		}
		for i := range tc.n {
			upPort := 0
			if tc.h == h1 && i == 0 {
				upPort = echoPort
			}
			id := fmt.Sprintf("%s%d", tc.prefix, i+2)
			sb := tc.h.addSandbox(t, id, id, layers, upPort)
			allSandboxes = append(allSandboxes, sb)
		}
	}

	// Open a live spliced stream to x.example.com:9000 on h1/h1s1.
	streamConn, err := net.Dial("tcp", allSandboxes[0].proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer streamConn.Close()
	_, _ = io.WriteString(streamConn, "CONNECT x.example.com:9000 HTTP/1.1\r\nHost: x.example.com:9000\r\n\r\n")
	br := bufio.NewReader(streamConn)
	if status, err := br.ReadString('\n'); err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(streamConn, "alive\n")
	if got, err := br.ReadString('\n'); err != nil || got != "alive\n" {
		t.Fatalf("initial echo = %q err=%v", got, err)
	}

	// Run `policy deny x.example.com --all` and verify < 2s across 10 sandboxes on 3 hosts.
	start := time.Now()
	_, errOut, code := mainRun(t, "policy", "deny", "x.example.com", "--all")
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("policy deny --all failed: code=%d err=%q", code, errOut)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("policy deny --all across 10 sandboxes on 3 hosts took %v, want <= 2s", elapsed)
	}

	// Every one of the 10 egress engines now refuses x.example.com.
	for i, sb := range allSandboxes {
		dec := sb.srv.Engine.Decide(egress.Request{Host: "x.example.com", Port: 443})
		if dec.Action != egress.ActionDeny {
			t.Errorf("sandbox %d (%s) decision for x.example.com = %+v, want deny", i, sb.manifest.ID, dec)
		}
	}

	// The open spliced stream to x.example.com closed immediately.
	_ = streamConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("open stream to x.example.com did not close after policy deny --all")
	}
}

func TestPolicyHandEditTildeApplyShowAndSessionRuleNoDrift(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	writeConfigFiles(t, "[sandbox]\nwall = \"process\"\npreset = \"balanced\"\n", "")
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatal(err)
	}
	layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sb := h1.addSandbox(t, "abc2", "work", layers, 0)

	// 1. Unchanged files -> ls shows no "~".
	lsOut, _, code := mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("initial ls: code=%d out:\n%s", code, lsOut)
	}

	// 2. Adding a rule --in the session leaves LayersHash unchanged -> still no "~".
	_, errOut, code := mainRun(t, "policy", "allow", "sess-only.example.com", "--in", "box/work")
	if code != 0 {
		t.Fatalf("policy allow --in: code=%d err=%q", code, errOut)
	}
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("ls after --in rule unexpectedly showed ~: code=%d out:\n%s", code, lsOut)
	}

	// 3. Hand edit config.toml (add deny + raise sandbox.wall to microvm).
	if err := os.WriteFile(client.SettingsPath(), []byte("[sandbox]\nwall = \"microvm\"\npreset = \"balanced\"\n[network]\ndeny = [\"hand-edited.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeReplace := h1.replaceOps
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || !strings.Contains(lsOut, "~") {
		t.Fatalf("ls after hand edit should show ~: code=%d out:\n%s", code, lsOut)
	}
	if h1.replaceOps != beforeReplace {
		t.Fatalf("ls sent %d policy.replace calls on hand edit alone, want 0", h1.replaceOps-beforeReplace)
	}

	// show names the changed layer ("all").
	showOut, _, code := mainRun(t, "show", "box/work")
	if code != 0 || !strings.Contains(showOut, "Policy changed") || !strings.Contains(showOut, "all") {
		t.Fatalf("show after hand edit missing changed layer: code=%d out:\n%s", code, showOut)
	}

	// policy apply --no-input without -y or --dry-run fails with exit 4 naming -y.
	if got, code := lineErr(t, "policy", "apply", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy apply --no-input: code=%d out=%q", code, got)
	}

	// policy apply --dry-run shows changes and sends nothing.
	dryOut, dryErr, code := mainRun(t, "policy", "apply", "--dry-run")
	if code != 0 || !strings.Contains(dryOut, "hand-edited.example.com") || !strings.Contains(dryOut, "at the next start") || !strings.Contains(dryErr, "Dry run") {
		t.Fatalf("policy apply --dry-run: code=%d out=%q err=%q", code, dryOut, dryErr)
	}
	if h1.replaceOps != beforeReplace {
		t.Fatalf("policy apply --dry-run unexpectedly sent policy.replace")
	}

	// policy apply -y pushes changes; running level stays process, show reports microvm at the next start, and ls clears ~.
	_, applyErr, code := mainRun(t, "policy", "apply", "-y")
	if code != 0 || !strings.Contains(applyErr, "Updated box/work") || !strings.Contains(applyErr, "sandbox.wall=microvm") {
		t.Fatalf("policy apply -y: code=%d err=%q", code, applyErr)
	}
	if sb.manifest.Wall.Level != api.LevelProcess {
		t.Errorf("running wall level changed to %q, want process", sb.manifest.Wall.Level)
	}
	lsOut, _, code = mainRun(t, "ls")
	if code != 0 || strings.Contains(lsOut, "~") {
		t.Fatalf("ls after policy apply still showed ~: code=%d out:\n%s", code, lsOut)
	}
	showOut, _, code = mainRun(t, "show", "box/work")
	if code != 0 || !strings.Contains(showOut, "process (microvm at the next start)") {
		t.Fatalf("show after wall raise missing 'at the next start': code=%d out:\n%s", code, showOut)
	}
}

func TestPolicyApplyDryRunAndUnconfirmedDoNotWritePending(t *testing.T) {
	hDown := newLiveTestHost("box-offline")
	hDown.blocked.Store(true)
	registerMultiLiveHosts(t, hDown)
	writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")

	// 1. policy apply --dry-run must NOT mutate policy-pending.json.
	_, errOut, code := mainRun(t, "policy", "apply", "--dry-run")
	if code != 0 || !strings.Contains(errOut, "box-offline") {
		t.Fatalf("policy apply --dry-run: code=%d err=%q", code, errOut)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || len(pf.Hosts) != 0 {
		t.Fatalf("policy apply --dry-run wrote policy-pending.json: %+v err=%v", pf.Hosts, err)
	}

	// 2. policy apply --no-input without -y fails exit 4 and writes NO policy-pending.json.
	if got, code := lineErr(t, "policy", "apply", "--no-input"); code != 4 || !strings.Contains(got, "-y") {
		t.Fatalf("policy apply --no-input with unreachable host: code=%d out=%q", code, got)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || len(pf.Hosts) != 0 {
		t.Fatalf("unconfirmed policy apply wrote policy-pending.json: %+v err=%v", pf.Hosts, err)
	}

	// 3. policy apply -y confirms queuing policy-pending.json for the offline host.
	_, errOut, code = mainRun(t, "policy", "apply", "-y")
	if code != 0 || !strings.Contains(errOut, "box-offline") {
		t.Fatalf("policy apply -y with unreachable host: code=%d err=%q", code, errOut)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || !pf.Hosts["box-offline"].Layers {
		t.Fatalf("confirmed policy apply -y did not queue box-offline: %+v err=%v", pf.Hosts, err)
	}
}

func TestPolicyPushFailurePendingErrorAndPolicyListError(t *testing.T) {
	t.Run("live push failure reported in JSON and exits non-zero", func(t *testing.T) {
		h1 := newLiveTestHost("box")
		h1.failReplace.Store(true)
		registerMultiLiveHosts(t, h1)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		s, err := client.LoadSettingsRawStrict()
		if err != nil {
			t.Fatal(err)
		}
		layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		h1.addSandbox(t, "f2a3", "app", layers, 0)

		out, errOut, code := mainRun(t, "policy", "allow", "fail-push.example.com", "--all", "--json")
		if code == 0 {
			t.Fatalf("policy allow --all --json with failing replace exited 0: out=%q err=%q", out, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("unmarshal JSON %q: %v", out, err)
		}
		failed, _ := doc["failed"].([]any)
		if len(failed) != 1 {
			t.Fatalf("expected 1 failed sandbox in JSON, got %+v", doc)
		}

		// Text mode also exits non-zero and reports the failure.
		_, errOut, code = mainRun(t, "policy", "deny", "fail-text.example.com", "--all")
		if code == 0 || !strings.Contains(errOut, "replace failed by test") {
			t.Fatalf("policy deny --all text mode: code=%d err=%q", code, errOut)
		}

		// policy apply -y --json also exits non-zero when replace fails.
		out, errOut, code = mainRun(t, "policy", "apply", "-y", "--json")
		if code == 0 {
			t.Fatalf("policy apply -y --json with failing replace exited 0: out=%q err=%q", out, errOut)
		}
		var applyDoc map[string]any
		if err := json.Unmarshal([]byte(out), &applyDoc); err != nil {
			t.Fatalf("unmarshal apply JSON %q: %v", out, err)
		}
		if af, _ := applyDoc["failed"].([]any); len(af) != 1 {
			t.Fatalf("expected 1 failed sandbox in policy apply JSON, got %+v", applyDoc)
		}
	})

	t.Run("pending-file persistence error fails closed", func(t *testing.T) {
		hDown := newLiveTestHost("box-offline")
		hDown.blocked.Store(true)
		registerMultiLiveHosts(t, hDown)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		// Block policy-pending.json by creating a directory at its path.
		if err := os.MkdirAll(client.PolicyPendingPath(), 0o700); err != nil {
			t.Fatal(err)
		}

		// policy allow --all must not swallow PushPolicyToHosts pending-write error.
		_, errOut, code := mainRun(t, "policy", "allow", "pending-err.example.com", "--all")
		if code == 0 {
			t.Fatalf("policy allow --all succeeded despite EISDIR pending file: err=%q", errOut)
		}

		// policy apply -y with no reachable diffs must fail closed when MarkPolicyPending fails.
		_, errOut, code = mainRun(t, "policy", "apply", "-y")
		if code == 0 || strings.Contains(errOut, "will apply at next contact") {
			t.Fatalf("policy apply -y did not fail closed on pending-file error: code=%d err=%q", code, errOut)
		}
	})

	t.Run("PolicyList error marks host unreached instead of fabricating diff", func(t *testing.T) {
		h1 := newLiveTestHost("box")
		h1.failPolicyList.Store(true)
		registerMultiLiveHosts(t, h1)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		s, err := client.LoadSettingsRawStrict()
		if err != nil {
			t.Fatal(err)
		}
		layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		h1.addSandbox(t, "p2k3", "app", layers, 0)
		// Cause drift in config.toml so collectOneHostPolicyDiffs queries PolicyList.
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"drifted.example.com\"]\n", "")

		out, errOut, code := mainRun(t, "policy", "apply", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("policy apply --dry-run --json: code=%d out=%q err=%q", code, out, errOut)
		}
		var doc struct {
			Changes   []map[string]any `json:"changes"`
			Unreached []string         `json:"unreached"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("unmarshal JSON %q: %v", out, err)
		}
		if len(doc.Changes) != 0 || !slices.Equal(doc.Unreached, []string{"box"}) {
			t.Fatalf("PolicyList error fabricated diffs: changes=%+v unreached=%v", doc.Changes, doc.Unreached)
		}
	})

	t.Run("live push reports partial updates and returns policy_pending_failed on pending write error", func(t *testing.T) {
		hLive := newLiveTestHost("box-live")
		hDown := newLiveTestHost("box-down")
		hDown.blocked.Store(true)
		registerMultiLiveHosts(t, hLive, hDown)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n", "")
		s, err := client.LoadSettingsRawStrict()
		if err != nil {
			t.Fatal(err)
		}
		layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box-live"}, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		hLive.addSandbox(t, "p3k4", "app", layers, 0)
		writeConfigFiles(t, "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"partial.example.com\"]\n", "")
		// Block policy-pending.json.lock (not policy-pending.json itself) so
		// LoadPolicyPending succeeds before the live push and MarkPolicyPending
		// fails when persisting the unreachable host afterwards.
		if err := os.MkdirAll(client.PolicyPendingPath()+".lock", 0o700); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := mainRun(t, "policy", "apply", "-y")
		if code == 0 {
			t.Fatalf("expected non-zero exit on pending write error, err=%q", errOut)
		}
		if !strings.Contains(errOut, "Updated box-live/app") {
			t.Fatalf("partial push updates hidden before pending error:\n%s", errOut)
		}
		if !strings.Contains(errOut, "policy apply again") || strings.Contains(errOut, "debug bundle") {
			t.Fatalf("expected policy_pending_failed hint instead of internal debug bundle:\n%s", errOut)
		}
	})

	t.Run("interactive snapshot locks policy atomically and returns config_too_large UserError", func(t *testing.T) {
		st := client.NewStore(client.Roots{
			ConfigDir: t.TempDir(),
			CacheDir:  t.TempDir(),
			StateDir:  t.TempDir(),
		})
		ctx := client.WithStore(context.Background(), st)
		if err := os.MkdirAll(filepath.Dir(st.SettingsPath()), 0o700); err != nil {
			t.Fatal(err)
		}
		// Oversized config.toml must return config_too_large, not raw ConfigReadError.
		if err := os.WriteFile(st.SettingsPath(), []byte(strings.Repeat("#", (1<<20)+16)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := policyFilesDigest(st)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "config_too_large" {
			t.Fatalf("policyFilesDigest(oversized) = %#v, want config_too_large UserError", err)
		}

		// Valid config: interactive loadPolicyApplySnapshot must block while LockPolicy
		// is held and release LockPolicy immediately after taking the snapshot.
		if err := os.WriteFile(st.SettingsPath(), []byte("[sandbox]\npreset = \"balanced\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		unlockHeld, err := client.LockPolicy(ctx)
		if err != nil {
			t.Fatalf("LockPolicy: %v", err)
		}
		shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		if _, _, _, _, err := loadPolicyApplySnapshot(shortCtx, st, false, false); err == nil {
			unlockHeld()
			t.Fatal("interactive loadPolicyApplySnapshot proceeded while LockPolicy was held")
		}
		unlockHeld()

		_, _, _, snapUnlock, err := loadPolicyApplySnapshot(ctx, st, false, false)
		if err != nil {
			t.Fatalf("loadPolicyApplySnapshot after unlock: %v", err)
		}
		if snapUnlock != nil {
			snapUnlock()
			t.Fatal("interactive loadPolicyApplySnapshot kept LockPolicy held after snapshot")
		}
	})
}
