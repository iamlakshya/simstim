package api

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Classifier policy constants and defaults (isolation spec 7.8 and 8.3).
const (
	ClassifierJudgeNone    = "none"
	ClassifierJudgeModel   = "model"
	ClassifierJudgeCommand = "command"

	ClassifierUnsureAsk  = "ask"
	ClassifierUnsureDeny = "deny"

	ClassifierScopeOnce    = "once"
	ClassifierScopeSession = "session"

	DefaultClassifierJudge       = ClassifierJudgeNone
	DefaultClassifierUnsure      = ClassifierUnsureAsk
	DefaultClassifierMaxScope    = ClassifierScopeSession
	DefaultClassifierTimeout     = "5s"
	DefaultClassifierTimeoutDur  = 5 * time.Second
	MinClassifierTimeoutDur      = 50 * time.Millisecond
	MaxClassifierTimeoutDur      = 30 * time.Second
	DefaultClassifierRate        = 20
	MaxClassifierRate            = 600
	MaxClassifierTransparentWait = 3 * time.Second
	ClassifierRefusalLimit       = 5
	ClassifierRefusalWindow      = 10 * time.Minute

	ClassifierJudgeHint    = `Set [classifier] judge = "none", "model" or "command" in config.toml.`
	ClassifierUnsureHint   = `Set [classifier] unsure = "ask" or "deny" in config.toml.`
	ClassifierMaxScopeHint = `Set [classifier] max_scope = "once" or "session" in config.toml.`
	ClassifierTimeoutHint  = `Set [classifier] timeout = "5s" in config.toml (50ms to 30s).`
	ClassifierRateHint     = `Set [classifier] rate = 20 in config.toml (1 to 600 calls per minute).`
)

// ClassifierConfig holds the [classifier] settings for network.unknown =
// "classify" (isolation spec 7.8 and 8.3). It never stores secret values; Key
// names an entry under [secrets] in config.toml.
type ClassifierConfig struct {
	Judge      string `toml:"judge,omitempty" json:"judge,omitempty"`
	Endpoint   string `toml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Model      string `toml:"model,omitempty" json:"model,omitempty"`
	Key        string `toml:"key,omitempty" json:"key,omitempty"`
	Command    string `toml:"command,omitempty" json:"command,omitempty"`
	Unsure     string `toml:"unsure,omitempty" json:"unsure,omitempty"`
	MaxScope   string `toml:"max_scope,omitempty" json:"max_scope,omitempty"`
	Timeout    string `toml:"timeout,omitempty" json:"timeout,omitempty"`
	Rate       int    `toml:"rate,omitempty" json:"rate,omitempty"`
	RDAP       *bool  `toml:"rdap,omitempty" json:"rdap,omitempty"`
	Popularity string `toml:"popularity,omitempty" json:"popularity,omitempty"`
}

// IsZero reports whether every field of c is unset.
func (c ClassifierConfig) IsZero() bool {
	return strings.TrimSpace(c.Judge) == "" &&
		strings.TrimSpace(c.Endpoint) == "" &&
		strings.TrimSpace(c.Model) == "" &&
		strings.TrimSpace(c.Key) == "" &&
		strings.TrimSpace(c.Command) == "" &&
		strings.TrimSpace(c.Unsure) == "" &&
		strings.TrimSpace(c.MaxScope) == "" &&
		strings.TrimSpace(c.Timeout) == "" &&
		c.Rate == 0 &&
		c.RDAP == nil &&
		strings.TrimSpace(c.Popularity) == ""
}

// RDAPEnabled reports whether optional RDAP domain-age lookups are turned on
// (false by default, isolation spec 7.8).
func (c ClassifierConfig) RDAPEnabled() bool {
	return c.RDAP != nil && *c.RDAP
}

// ClassifierJudgeMessage formats the validation error for classifier.judge.
func ClassifierJudgeMessage(raw string) string {
	return fmt.Sprintf("classifier.judge is %q, and it must be none, model or command.", raw)
}

// ClassifierUnsureMessage formats the validation error for classifier.unsure.
func ClassifierUnsureMessage(raw string) string {
	return fmt.Sprintf("classifier.unsure is %q, and it must be ask or deny.", raw)
}

// ClassifierMaxScopeMessage formats the validation error for classifier.max_scope.
func ClassifierMaxScopeMessage(raw string) string {
	return fmt.Sprintf("classifier.max_scope is %q, and it must be once or session.", raw)
}

// ClassifierTimeoutMessage formats the validation error for classifier.timeout.
func ClassifierTimeoutMessage(raw string) string {
	return fmt.Sprintf("classifier.timeout is %q, and it must be a duration from 50ms to 30s.", raw)
}

// ClassifierRateMessage formats the validation error for classifier.rate.
func ClassifierRateMessage(rate int) string {
	return fmt.Sprintf("classifier.rate is %d, and it must be between 1 and %d calls per minute.", rate, MaxClassifierRate)
}

// ParseClassifierJudge validates classifier.judge and defaults empty to "none".
func ParseClassifierJudge(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultClassifierJudge, nil
	}
	switch s {
	case ClassifierJudgeNone, ClassifierJudgeModel, ClassifierJudgeCommand:
		return s, nil
	default:
		return "", fmt.Errorf("%s Try: %s", ClassifierJudgeMessage(raw), ClassifierJudgeHint)
	}
}

// ParseClassifierUnsure validates classifier.unsure and defaults empty to "ask".
func ParseClassifierUnsure(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultClassifierUnsure, nil
	}
	switch s {
	case ClassifierUnsureAsk, ClassifierUnsureDeny:
		return s, nil
	default:
		return "", fmt.Errorf("%s Try: %s", ClassifierUnsureMessage(raw), ClassifierUnsureHint)
	}
}

// ParseClassifierMaxScope validates classifier.max_scope and defaults empty to "session".
func ParseClassifierMaxScope(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultClassifierMaxScope, nil
	}
	switch s {
	case ClassifierScopeOnce, ClassifierScopeSession:
		return s, nil
	default:
		return "", fmt.Errorf("%s Try: %s", ClassifierMaxScopeMessage(raw), ClassifierMaxScopeHint)
	}
}

// ParseClassifierTimeout validates classifier.timeout (50ms to 30s), defaulting
// empty to 5s.
func ParseClassifierTimeout(raw string) (time.Duration, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultClassifierTimeoutDur, DefaultClassifierTimeout, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < MinClassifierTimeoutDur || d > MaxClassifierTimeoutDur {
		return 0, "", fmt.Errorf("%s Try: %s", ClassifierTimeoutMessage(raw), ClassifierTimeoutHint)
	}
	return d, s, nil
}

// ParseClassifierRate validates classifier.rate, defaulting 0 to 20.
func ParseClassifierRate(rate int) (int, error) {
	if rate == 0 {
		return DefaultClassifierRate, nil
	}
	if rate < 0 || rate > MaxClassifierRate {
		return 0, fmt.Errorf("%s Try: %s", ClassifierRateMessage(rate), ClassifierRateHint)
	}
	return rate, nil
}

// CheckClassifierEndpoint validates a judge model endpoint URL. Non-loopback
// endpoints must use https:// (verified TLS, spec 7.8); loopback endpoints
// (127.0.0.1, ::1, localhost) may use http:// for local models such as Ollama.
func CheckClassifierEndpoint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", hintError(fmt.Sprintf("classifier.endpoint %q is not a valid URL", raw), "Set an https:// URL or a local http://127.0.0.1:11434/v1 endpoint.")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", hintError(fmt.Sprintf("classifier.endpoint %q must use https or http", raw), "Use https:// for remote APIs or http://127.0.0.1:11434/v1 for a local model.")
	}
	if u.User != nil {
		return "", hintError(fmt.Sprintf("classifier.endpoint %q must not embed credentials in the URL", raw), "Put the secret name in [classifier] key instead.")
	}
	if scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return "", hintError(fmt.Sprintf("classifier.endpoint %q must use https for non-loopback hosts", raw), "Change http:// to https://.")
	}
	return s, nil
}

// IsLoopbackHost reports whether host names the local loopback address
// (localhost, 127.0.0.0/8 or ::1).
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateClassifierConfig validates and normalises c, returning a copy with
// defaults applied. When requireComplete is true (for example when
// network.unknown = "classify"), model and command modes require their
// mandatory fields (endpoint/model or command).
func ValidateClassifierConfig(c ClassifierConfig, requireComplete bool) (ClassifierConfig, error) {
	out := c
	judge, err := ParseClassifierJudge(c.Judge)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.Judge = judge

	unsure, err := ParseClassifierUnsure(c.Unsure)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.Unsure = unsure

	maxScope, err := ParseClassifierMaxScope(c.MaxScope)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.MaxScope = maxScope

	_, timeoutRaw, err := ParseClassifierTimeout(c.Timeout)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.Timeout = timeoutRaw

	rate, err := ParseClassifierRate(c.Rate)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.Rate = rate

	endpoint, err := CheckClassifierEndpoint(c.Endpoint)
	if err != nil {
		return ClassifierConfig{}, err
	}
	out.Endpoint = endpoint
	out.Model = strings.TrimSpace(c.Model)
	out.Key = strings.TrimSpace(c.Key)
	out.Command = strings.TrimSpace(c.Command)
	out.Popularity = strings.TrimSpace(c.Popularity)

	if strings.ContainsAny(out.Command, "\x00\r\n") {
		return ClassifierConfig{}, hintError("classifier.command must not contain control characters", "Pass an executable path and arguments on one line.")
	}
	if strings.ContainsAny(out.Popularity, "\x00\r\n") {
		return ClassifierConfig{}, hintError("classifier.popularity must not contain control characters", "Pass a local rank file path.")
	}
	if requireComplete {
		switch out.Judge {
		case ClassifierJudgeModel:
			if out.Endpoint == "" {
				return ClassifierConfig{}, hintError(`classifier.judge = "model" requires classifier.endpoint`, `Set endpoint = "http://127.0.0.1:11434/v1" or "https://api.anthropic.com/v1/messages".`)
			}
			if out.Model == "" {
				return ClassifierConfig{}, hintError(`classifier.judge = "model" requires classifier.model`, `Set model = "qwen2.5:7b" or "claude-haiku-4-5".`)
			}
		case ClassifierJudgeCommand:
			if out.Command == "" {
				return ClassifierConfig{}, hintError(`classifier.judge = "command" requires classifier.command`, "Set command to the path of a judge program on the host.")
			}
		}
	}
	return out, nil
}
