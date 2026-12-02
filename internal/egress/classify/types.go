package classify

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// Decision is the outcome of classifying an unknown network flow.
type Decision string

const (
	// DecisionAllow permits the flow at the clamped scope.
	DecisionAllow Decision = "allow"
	// DecisionDeny refuses the flow immediately.
	DecisionDeny Decision = "deny"
	// DecisionUnsure defers the flow to classifier.unsure ("ask" or "deny").
	DecisionUnsure Decision = "unsure"
)

// JudgeRequest carries ONLY the structured fields permitted by isolation spec
// 7.8. It never carries query strings, HTTP headers, request or response
// bodies, agent prose or tool output. Host, Method and Path are untrusted
// destination fields and are always encoded strictly as JSON data.
type JudgeRequest struct {
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Registrable    string   `json:"registrable,omitempty"`
	AlreadyReached bool     `json:"already_reached"`
	DomainAge      string   `json:"domain_age,omitempty"`
	Popularity     string   `json:"popularity,omitempty"`
	Method         string   `json:"method,omitempty"`
	Path           string   `json:"path,omitempty"`
	Repo           string   `json:"repo,omitempty"`
	Ecosystems     []string `json:"ecosystems,omitempty"`
	Agent          string   `json:"agent,omitempty"`
	Profile        string   `json:"profile,omitempty"`
	Task           string   `json:"task,omitempty"`
}

// JudgeAnswer is the strict structured answer returned by a model or command judge.
type JudgeAnswer struct {
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason"`
	Scope    string   `json:"scope,omitempty"`
}

// Judge evaluates a structured JudgeRequest and returns a JudgeAnswer.
type Judge interface {
	Judge(ctx context.Context, req JudgeRequest) (JudgeAnswer, error)
}

// Input describes one unmatched network flow presented to Classifier.Classify.
type Input struct {
	Host        string
	Port        int
	Method      string
	Path        string
	Transparent bool
	// Deadline optionally bounds the overall transparent wait across facts
	// collection and judge waiting so the caller's flow cap is shared.
	Deadline time.Time
}

// Result is the outcome of running the five-step classifier on an Input.
type Result struct {
	Decision     Decision
	Rule         string // "classify:<step>"
	Why          string
	Scope        string // clamped to <= max_scope when Decision == DecisionAllow
	WaitTimedOut bool   // true when a transparent flow hit the 3s cap while the judge keeps running
}

// LateAllowEvent is delivered when a judge answers "allow" after a transparent
// flow already hit its 3-second wait cap, so the egress server can install the
// clamped rule for the agent's retry (spec 7.8).
type LateAllowEvent struct {
	Host   string
	Port   int
	Scope  string
	Rule   string
	Reason string
}

// SessionContext carries trusted-side metadata describing the session. None of
// these values come from inside the sandbox.
type SessionContext struct {
	Agent      string
	Profile    string
	Repo       string
	Ecosystems []string
	Task       string
}

// Options configures a Classifier.
type Options struct {
	Config          api.ClassifierConfig
	Session         SessionContext
	Rules           *RuleSet
	Facts           *FactsCollector
	RDAPClient      *http.Client // optional HTTP client for RDAP lookups (SafeDialer in egress)
	Judge           Judge
	AllowedHosts    func() []string
	OnLateAllow     func(LateAllowEvent)
	OnUnavailable   func(reason string)
	TransparentWait time.Duration // optional override; default 3s (spec 7.8)
	Now             func() time.Time
}

// ClampScope clamps a judge's requested scope so it never exceeds maxScope
// (and never exceeds "session"). Unknown or empty scopes clamp to "once".
func ClampScope(requested, maxScope string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	maxScope = strings.ToLower(strings.TrimSpace(maxScope))
	if maxScope != api.ClassifierScopeSession {
		return api.ClassifierScopeOnce
	}
	if req == api.ClassifierScopeSession {
		return api.ClassifierScopeSession
	}
	return api.ClassifierScopeOnce
}
