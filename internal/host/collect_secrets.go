package host

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/redact"
)

// The values of the host's alerts file never leave the host in a bundle or in
// session logs (decision 0025, DX 11). The bridge reads them from alerts.toml,
// and replaces them in each file before debug.read or logs sends it, as
// alerts.Redact shows them: a token or a header's value becomes (hidden), and
// an address keeps only its scheme and host.

// alertSecrets reads the values to replace from the host's alerts file,
// longest first, so that a value inside another goes after it. A genuinely
// absent alerts file returns nil, nil; unreadable or malformed config or token
// files fail closed so opaque credentials cannot leave the host unredacted.
func alertSecrets() ([]redact.Rule, error) {
	cfgPath := paths.AlertsConfig()
	c, exists, err := alerts.Read(cfgPath)
	if err != nil {
		return nil, UserError("redact_failed",
			fmt.Sprintf("could not read alerts configuration for redaction: %v", err),
			fmt.Sprintf("Fix or remove %s and try again.", homeRel(cfgPath, "")))
	}
	if !exists {
		return nil, nil
	}
	var pairs [][2]string
	add := func(v, with string) {
		if len(v) < redact.MinSecretLen {
			return
		}
		pairs = append(pairs, [2]string{v, with})
	}
	for _, d := range c.Destinations {
		add(d.Token, alerts.Hidden)
		if d.TokenFile != "" {
			tok, terr := alerts.ReadToken(d.TokenFile)
			if terr != nil {
				return nil, UserError("redact_failed",
					fmt.Sprintf("could not read alert token file %s for redaction: %v", d.TokenFile, terr),
					"Fix or remove token_file in alerts.toml and try again.")
			}
			add(tok, alerts.Hidden)
		}
		add(d.URL, alerts.RedactURL(d.URL))
		for _, v := range d.Headers {
			add(v, alerts.Hidden)
		}
		// A command can hold a token too. holder.log names a destination
		// by alerts.Target: the start of a command line.
		add(d.Run, alerts.Hidden)
		if d.Type == "command" {
			add(alerts.Target(d), alerts.Hidden)
			add(strings.TrimSuffix(alerts.Target(d), "…"), alerts.Hidden)
		}
	}
	return redact.BuildRulesFromPairs(pairs), nil
}

// sessionHostSecrets returns all host-side literal secret redaction rules for
// session m: the host's alerts.toml values plus any host-held subscription
// credentials (such as ~/.codex/auth.json) associated with the session.
func sessionHostSecrets(m *Manifest) ([]redact.Rule, error) {
	alertRules, err := alertSecrets()
	if err != nil {
		return nil, err
	}
	subRules, err := hostSubscriptionSecrets(m)
	if err != nil {
		redact.ClearRules(alertRules)
		return nil, err
	}
	return redact.MergeRules(alertRules, subRules), nil
}

// bundleHostSecrets returns all host-side literal secret redaction rules for a
// debug bundle covering ids: alerts.toml values plus host-held subscription
// credentials for every included session.
func bundleHostSecrets(ids []string) ([]redact.Rule, error) {
	rules, err := alertSecrets()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		m, merr := LoadManifest(id)
		if merr != nil {
			if errors.Is(merr, os.ErrNotExist) {
				continue
			}
			redact.ClearRules(rules)
			return nil, UserError("redact_failed",
				fmt.Sprintf("could not read session %s manifest for redaction: %v", id, merr),
				"Fix or remove the damaged session before collecting a debug bundle.")
		}
		subRules, serr := hostSubscriptionSecrets(m)
		if serr != nil {
			redact.ClearRules(rules)
			return nil, serr
		}
		rules = redact.MergeRules(rules, subRules)
	}
	return rules, nil
}

func hostSubscriptionSecrets(m *Manifest) ([]redact.Rule, error) {
	if m == nil || m.Wall == nil || m.Wall.SubscriptionAuth != "host" {
		return nil, nil
	}
	agent, ok := agents.Find(m.Agent.Kind)
	if !ok || agent.SubscriptionGateway == nil || agent.SubscriptionGateway.AuthFile == "" {
		return nil, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, UserError("redact_failed",
			"could not locate home directory to read host subscription credentials for redaction",
			"Set HOME so host subscription credentials can be redacted before exporting logs.")
	}
	authPath := filepath.Join(home, filepath.FromSlash(agent.SubscriptionGateway.AuthFile))
	raw, err := diag.ReadPlain(authPath, 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, UserError("redact_failed",
			fmt.Sprintf("could not read host subscription credentials %s for redaction: %v", homeRel(authPath, home), err),
			"Check file permissions or remove the unreadable credential file and try again.")
	}
	defer clear(raw)
	var doc struct {
		OpenAIAPIKey string `json:"OPENAI_API_KEY"`
		Tokens       struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			IDToken      string `json:"id_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, UserError("redact_failed",
			fmt.Sprintf("could not parse host subscription credentials %s for redaction: %v", homeRel(authPath, home), err),
			"Fix or re-authenticate the host subscription credential file and try again.")
	}
	vals := []string{doc.OpenAIAPIKey, doc.Tokens.AccessToken, doc.Tokens.RefreshToken, doc.Tokens.IDToken}
	defer clear(vals)
	return redact.BuildRules(vals, redact.Placeholder), nil
}

// httpBody is the body of an HTTP error that alerts.Dispatch logs, such as
// HTTP 401: {"error":…}, up to the end of slog's quoted value. A server can
// echo a token in it, so the host hides it.
var httpBody = regexp.MustCompile(`(HTTP [0-9]{3}(?: \([^)"\n]*\))?: )((?:[^"\\\n]|\\.)+)`)

// hideHTTPBodies hides the body of each HTTP error in b, and counts them.
func hideHTTPBodies(b []byte) ([]byte, int) {
	n := 0
	b = httpBody.ReplaceAllFunc(b, func(m []byte) []byte {
		n++
		sub := httpBody.FindSubmatch(m)
		return append(append([]byte(nil), sub[1]...), alerts.Hidden...)
	})
	return b, n
}

// replaceSecrets replaces each secret rule and well-known token shape in b,
// and hides the body of each HTTP error. It counts the replacements.
func replaceSecrets(b []byte, secrets []redact.Rule) ([]byte, int) {
	b, n := redact.Text(b, secrets)
	b, bodies := hideHTTPBodies(b)
	return b, n + bodies
}

// collectMax is the largest file that debug.collect lists, or that
// holdsSecret reads: the limits of the debug files keep them well under it.
const collectMax = 64 << 20

// holdsSecret reports whether the file at path holds a secret value or token
// shape: for a profile, once gunzipped. The bridge leaves such a binary file
// out, because it cannot replace a value in it. Read errors, decompression
// failures or oversized profiles all fail closed (returning true) so unscanned
// data never leaves the host.
func holdsSecret(path string, secrets []redact.Rule) bool {
	b, err := diag.ReadPlain(path, collectMax)
	if err != nil {
		return true
	}
	if strings.HasSuffix(path, ".pprof") {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return true
		}
		plain, readErr := io.ReadAll(io.LimitReader(z, collectMax+1))
		closeErr := z.Close()
		if readErr != nil || closeErr != nil || int64(len(plain)) > collectMax {
			return true
		}
		b = plain
	}
	for _, s := range secrets {
		if len(s.Needle) > 0 && bytes.Contains(b, s.Needle) {
			return true
		}
	}
	return redact.HasTokenShape(b)
}

type logFieldSlot struct {
	entry int
	key   string
}

// redactEntriesWithSupervisor asks a running walled session's supervisor to
// redact entries against its in-memory session secrets without exposing raw
// secret values over the socket. If the running supervisor fails to redact any
// batch, it returns an error so unredacted entries are never emitted.
func redactEntriesWithSupervisor(m *Manifest, entries []api.SessionLogEntry) error {
	if m == nil || !isWalled(m) || len(entries) == 0 {
		return nil
	}
	supID := m.ID
	if m.SandboxOf != "" && validID(m.SandboxOf) {
		supID = m.SandboxOf
	}
	if !alive(supID) {
		return nil
	}
	lines, slots := collectLogRedactionSlots(entries)
	const maxBatchLines = 256
	const maxBatchBytes = 256 << 10
	for start := 0; start < len(lines); {
		end := nextLogRedactBatchEnd(lines, start, maxBatchLines, maxBatchBytes)
		if err := applySupervisorRedactionBatch(supID, entries, lines[start:end], slots[start:end]); err != nil {
			return err
		}
		start = end
	}
	return nil
}

func collectLogRedactionSlots(entries []api.SessionLogEntry) ([]string, []logFieldSlot) {
	var lines []string
	var slots []logFieldSlot
	for i := range entries {
		if entries[i].Message != "" {
			lines = append(lines, entries[i].Message)
			slots = append(slots, logFieldSlot{entry: i})
		}
		if len(entries[i].Fields) == 0 {
			continue
		}
		keys := make([]string, 0, len(entries[i].Fields))
		for k := range entries[i].Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := entries[i].Fields[k]; v != "" {
				lines = append(lines, v)
				slots = append(slots, logFieldSlot{entry: i, key: k})
			}
		}
	}
	return lines, slots
}

func nextLogRedactBatchEnd(lines []string, start, maxLines, maxBytes int) int {
	end, batchBytes := start, 0
	for end < len(lines) && end-start < maxLines {
		if end > start && batchBytes+len(lines[end]) > maxBytes {
			break
		}
		batchBytes += len(lines[end])
		end++
	}
	return end
}

func applySupervisorRedactionBatch(supID string, entries []api.SessionLogEntry, lines []string, slots []logFieldSlot) error {
	raw, err := HolderRequest(supID, "redact", RedactRequest{Lines: lines}, 2*time.Second)
	if err != nil {
		return UserError("redact_failed", fmt.Sprintf("could not redact session logs with the running supervisor: %v", err),
			"Try again once the session supervisor responds, or inspect logs after the session stops.")
	}
	var rep RedactReply
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Lines) != len(slots) {
		return UserError("redact_failed", "the session supervisor returned an invalid redaction response",
			"Try again or inspect logs after the session stops.")
	}
	for i, redacted := range rep.Lines {
		slot := slots[i]
		if slot.key == "" {
			entries[slot.entry].Message = redacted
		} else {
			entries[slot.entry].Fields[slot.key] = redacted
		}
	}
	return nil
}
