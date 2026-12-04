package api

import (
	"fmt"
	"maps"
	"strings"
	"unicode/utf8"
)

// Defaults and hints for session network budgets (isolation spec 7.2 and 17.8).
const (
	DefaultUploadBudget      = "16M"
	DefaultUploadBudgetBytes = 16 << 20

	ModelBudgetHint  = "Set network.model_budget to 0 (no limit) or a positive integer token count in config.toml."
	UploadBudgetHint = `Set network.upload_budget to "0" (no limit) or a size such as "16M" in config.toml.`

	// MaxUsageModelKeyLen caps each provider-supplied model name stored in
	// SessionUsage.ByModel (in UTF-8 bytes).
	MaxUsageModelKeyLen = 128
	// MaxUsageModels caps distinct model keys tracked in SessionUsage.ByModel;
	// overflow entries fold into UsageModelOther while preserving totals.
	MaxUsageModels = 256
	// UsageModelOther is the overflow bucket key used once ByModel reaches
	// MaxUsageModels entries.
	UsageModelOther = "other"
)

// TokenUsage holds model token counts reported by a provider response or
// accumulated across a session (isolation spec 17.8).
type TokenUsage struct {
	Model               string `json:"model,omitempty"`
	InputTokens         int64  `json:"input_tokens,omitempty"`
	CacheCreationTokens int64  `json:"cache_creation_input_tokens,omitempty"`
	CacheReadTokens     int64  `json:"cache_read_input_tokens,omitempty"`
	OutputTokens        int64  `json:"output_tokens,omitempty"`
	ReasoningTokens     int64  `json:"reasoning_tokens,omitempty"`
	TotalTokens         int64  `json:"total_tokens,omitempty"`
	WebSearchRequests   int64  `json:"web_search_requests,omitempty"`
	Estimated           bool   `json:"estimated,omitempty"`
	Requests            int64  `json:"requests,omitempty"`
	EstimatedRequests   int64  `json:"estimated_requests,omitempty"`
}

// SessionUsage is the session-wide model token count and configured budget
// returned by show, ls --json and the egress usage query (isolation spec 17.8).
type SessionUsage struct {
	Total   TokenUsage            `json:"total"`
	ByModel map[string]TokenUsage `json:"by_model,omitempty"`
	Budget  int64                 `json:"budget,omitempty"`
}

// Clone returns a deep copy of u, or nil if u is nil.
func (u *SessionUsage) Clone() *SessionUsage {
	if u == nil {
		return nil
	}
	cp := *u
	if len(u.ByModel) > 0 {
		cp.ByModel = maps.Clone(u.ByModel)
	} else {
		cp.ByModel = nil
	}
	return &cp
}

// AddUsage folds src into dst, incrementing request and estimated counters.
func AddUsage(dst *TokenUsage, src TokenUsage) {
	dst.InputTokens += src.InputTokens
	dst.CacheCreationTokens += src.CacheCreationTokens
	dst.CacheReadTokens += src.CacheReadTokens
	dst.OutputTokens += src.OutputTokens
	dst.ReasoningTokens += src.ReasoningTokens
	dst.TotalTokens += src.TotalTokens
	dst.WebSearchRequests += src.WebSearchRequests
	if src.Requests > 0 {
		dst.Requests += src.Requests
	} else {
		dst.Requests++
	}
	switch {
	case src.EstimatedRequests > 0:
		dst.EstimatedRequests += src.EstimatedRequests
	case src.Estimated:
		dst.EstimatedRequests++
	}
}

// NormalizeUsageModelKey returns a bounded (at most MaxUsageModelKeyLen UTF-8
// bytes), terminal-safe map key for a provider-reported model name, defaulting
// empty names to "unknown".
func NormalizeUsageModelKey(model string) string {
	model = CleanText(strings.TrimSpace(model), MaxUsageModelKeyLen)
	for len(model) > MaxUsageModelKeyLen {
		_, sz := utf8.DecodeLastRuneInString(model)
		if sz <= 0 {
			model = model[:MaxUsageModelKeyLen]
			break
		}
		model = model[:len(model)-sz]
	}
	model = strings.TrimSpace(model)
	if model == "" {
		return "unknown"
	}
	return model
}

// AddUsageByModel folds rec into byModel under a bounded model key, collapsing
// distinct keys past MaxUsageModels into UsageModelOther so provider-supplied
// model names cannot grow manifests or egress memory without bound.
func AddUsageByModel(byModel map[string]TokenUsage, rec TokenUsage) map[string]TokenUsage {
	if byModel == nil {
		byModel = map[string]TokenUsage{}
	}
	key := NormalizeUsageModelKey(rec.Model)
	if _, exists := byModel[key]; !exists && key != UsageModelOther {
		distinct := len(byModel)
		if _, hasOther := byModel[UsageModelOther]; hasOther {
			distinct--
		}
		if distinct >= MaxUsageModels-1 {
			key = UsageModelOther
		}
	}
	cur := byModel[key]
	cur.Model = key
	AddUsage(&cur, rec)
	byModel[key] = cur
	return byModel
}

// ModelBudgetMessage returns the spec error sentence for an invalid
// network.model_budget value, without a trailing Try: hint.
func ModelBudgetMessage(tokens int64) string {
	return fmt.Sprintf("network.model_budget is %d, and it must be 0 or a positive number of tokens.", tokens)
}

// CheckModelBudget validates network.model_budget (0 for no limit, or a
// positive integer token count).
func CheckModelBudget(tokens int64) error {
	if tokens < 0 {
		return fmt.Errorf("%s Try: %s", ModelBudgetMessage(tokens), ModelBudgetHint)
	}
	return nil
}

// UploadBudgetMessage returns the error sentence for an invalid
// network.upload_budget value, without a trailing Try: hint.
func UploadBudgetMessage(raw string) string {
	return fmt.Sprintf(`network.upload_budget is %q, and it must be "0" or a size such as "16M".`, raw)
}

// ParseUploadBudget validates network.upload_budget (spec 7.2: empty defaults
// to "16M", "0" disables the cap, and positive sizes use powers of 1024 such
// as "512K", "16M", "16MiB" or "1G").
func ParseUploadBudget(raw string) (bytes int64, canonical string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultUploadBudgetBytes, DefaultUploadBudget, nil
	}
	if trimmed == "0" {
		return 0, "0", nil
	}
	n, perr := parseBinarySize(trimmed, true, true)
	if perr != nil {
		return 0, "", fmt.Errorf("%s Try: %s", UploadBudgetMessage(raw), UploadBudgetHint)
	}
	if n == 0 {
		return 0, "0", nil
	}
	return n, trimmed, nil
}
