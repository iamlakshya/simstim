package host

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/alerts"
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
// longest first, so that a value inside another goes after it. A missing
// or broken file has none.
func alertSecrets() []redact.Rule {
	c, exists, err := alerts.Read(paths.AlertsConfig())
	if err != nil || !exists {
		return nil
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
		add(tokenFileValue(d.TokenFile), alerts.Hidden)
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
	return redact.BuildRulesFromPairs(pairs)
}

// sessionHostSecrets returns all host-side literal secret redaction rules for
// session m: the host's alerts.toml values plus any host-held subscription
// credentials (such as ~/.codex/auth.json) associated with the session.
func sessionHostSecrets(m *Manifest) []redact.Rule {
	return redact.MergeRules(alertSecrets(), hostSubscriptionSecrets(m))
}

func hostSubscriptionSecrets(m *Manifest) []redact.Rule {
	if m == nil || m.Wall == nil || m.Wall.SubscriptionAuth != "host" {
		return nil
	}
	agent, ok := agents.Find(m.Agent.Kind)
	if !ok || agent.SubscriptionGateway == nil || agent.SubscriptionGateway.AuthFile == "" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	authPath := filepath.Join(home, filepath.FromSlash(agent.SubscriptionGateway.AuthFile))
	raw, err := diag.ReadPlain(authPath, 64<<10)
	if err != nil {
		return nil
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
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	vals := []string{doc.OpenAIAPIKey, doc.Tokens.AccessToken, doc.Tokens.RefreshToken, doc.Tokens.IDToken}
	defer clear(vals)
	return redact.BuildRules(vals, redact.Placeholder)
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

// tokenFileValue is the token in a destination's token file, or "".
func tokenFileValue(path string) string {
	if path == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, rest)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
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
// out, because it cannot replace a value in it.
func holdsSecret(path string, secrets []redact.Rule) bool {
	b, err := diag.ReadPlain(path, collectMax)
	if err != nil {
		return false // debug.read cannot send it either
	}
	if strings.HasSuffix(path, ".pprof") {
		if z, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if plain, err := io.ReadAll(io.LimitReader(z, collectMax)); err == nil {
				b = plain
			}
		}
	}
	for _, s := range secrets {
		if len(s.Needle) > 0 && bytes.Contains(b, s.Needle) {
			return true
		}
	}
	return redact.HasTokenShape(b)
}
