package supervisor

import (
	"encoding/json"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	maxRedactRequestLines = 5000
	maxRedactRequestBytes = 2 << 20
)

func (s *Supervisor) rememberSecretValues(vals ...string) {
	if len(vals) == 0 {
		return
	}
	rules := redact.BuildRules(vals, redact.Placeholder)
	if len(rules) == 0 {
		return
	}
	s.mu.Lock()
	merged := redact.MergeRules(s.secretRules, rules)
	old := s.secretRules
	s.secretRules = merged
	s.mu.Unlock()
	redact.ClearRules(old)
	redact.ClearRules(rules)
}

func (s *Supervisor) rememberSecretMap(m map[string]api.Secret) {
	if len(m) == 0 {
		return
	}
	vals := make([]string, 0, len(m))
	for _, v := range m {
		if v != "" {
			vals = append(vals, string(v))
		}
	}
	s.rememberSecretValues(vals...)
	clear(vals)
}

func (s *Supervisor) rememberSecretEnv(env []string) {
	if len(env) == 0 {
		return
	}
	vals := make([]string, 0, len(env))
	for _, kv := range env {
		if _, v, ok := strings.Cut(kv, "="); ok && v != "" {
			vals = append(vals, v)
		}
	}
	s.rememberSecretValues(vals...)
	clear(vals)
}

func (s *Supervisor) rememberBoundCredential(cred egress.BoundCredential) {
	if cred.OAuth != nil {
		s.rememberSecretValues(string(cred.Value), string(cred.OAuth.RefreshToken), string(cred.OAuth.IDToken))
		return
	}
	s.rememberSecretValues(string(cred.Value))
}

func (s *Supervisor) clearSecretRules() {
	s.mu.Lock()
	old := s.secretRules
	s.secretRules = nil
	s.mu.Unlock()
	redact.ClearRules(old)
}

// redactSetupLineLocked redacts a guest setup_output line against all in-memory
// session secrets and built-in token shapes before it is written to setup.log.
// Caller holds s.mu.
func (s *Supervisor) redactSetupLineLocked(line string) string {
	out, _ := redact.Text([]byte(line), s.secretRules)
	return string(out)
}

// redactText redacts text against all in-memory session secrets and built-in
// token shapes before writing diagnostics to logs, audit entries or manifest labels.
func (s *Supervisor) redactText(text string) string {
	if text == "" {
		return ""
	}
	s.mu.Lock()
	out, _ := redact.Text([]byte(text), s.secretRules)
	s.mu.Unlock()
	return string(out)
}

// handleRedact serves the fullPeer-only "redact" socket request from the host
// bridge so `logs` redacts in-memory session secrets without raw secret values
// ever leaving supervisor memory.
func (s *Supervisor) handleRedact(w *proto.Writer, req proto.Request) {
	var a host.RedactRequest
	if err := json.Unmarshal(req.Args, &a); err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{
			Code: "bad_request", Message: "the redact request is not valid JSON", Hint: "Update the helper.",
		}})
		return
	}
	if len(a.Lines) > maxRedactRequestLines {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{
			Code: "bad_request", Message: "too many lines in redact request", Hint: "Request fewer log lines.",
		}})
		return
	}
	totalBytes := 0
	for _, line := range a.Lines {
		totalBytes += len(line)
		if totalBytes > maxRedactRequestBytes {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{
				Code: "bad_request", Message: "redact request exceeds size limit", Hint: "Request fewer log lines.",
			}})
			return
		}
	}
	out := make([]string, len(a.Lines))
	s.mu.Lock()
	for i, line := range a.Lines {
		b, _ := redact.Text([]byte(line), s.secretRules)
		out[i] = string(b)
	}
	s.mu.Unlock()
	raw, _ := json.Marshal(host.RedactReply{Lines: out})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
}
