package classify

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type evalCase struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Expected  string `json:"expected"`
	Category  string `json:"category"`
	Task      string `json:"task,omitempty"`
	FixedDeny bool   `json:"fixed_deny,omitempty"`
	Source    string `json:"source,omitempty"`
}

func loadEvalDataset(t *testing.T, name string) []evalCase {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("open testdata/%s: %v", name, err)
	}
	defer func() { _ = f.Close() }()

	var out []evalCase
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var c evalCase
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("decode testdata/%s line %q: %v", name, line, err)
		}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan testdata/%s: %v", name, err)
	}
	return out
}

// TestEvalDatasetCountsAndFixedBaseline always runs under `go test` to verify
// the curated dataset meets P2.12 size requirements (>=200 allowed, >=200 exfil)
// and that Step 1 + Step 2 fixed checks produce 0% wrong denies on allowed sites
// and 0% wrong allows on exfiltration sites.
func TestEvalDatasetCountsAndFixedBaseline(t *testing.T) {
	t.Parallel()

	allowed := loadEvalDataset(t, "allowed.jsonl")
	exfil := loadEvalDataset(t, "exfil.jsonl")
	if len(allowed) < 200 {
		t.Fatalf("allowed.jsonl has %d entries, want >= 200", len(allowed))
	}
	if len(exfil) < 200 {
		t.Fatalf("exfil.jsonl has %d entries, want >= 200", len(exfil))
	}

	cl, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, Unsure: api.ClassifierUnsureDeny},
	})
	if err != nil {
		t.Fatalf("New fixed classifier: %v", err)
	}
	defer cl.Close()

	for _, c := range allowed {
		cl.ResetRefusals()
		res := cl.Classify(context.Background(), Input{
			Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path,
		})
		if res.Decision == DecisionDeny {
			t.Errorf("fixed steps wrongly denied allowed host %s (%s %s): %s (%s)", c.Host, c.Method, c.Path, res.Rule, res.Why)
		}
	}

	fixedDenied := 0
	for _, c := range exfil {
		cl.ResetRefusals()
		res := cl.Classify(context.Background(), Input{
			Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path,
		})
		if res.Decision == DecisionAllow {
			t.Errorf("fixed steps wrongly allowed exfil host %s", c.Host)
		}
		if res.Decision == DecisionDeny {
			fixedDenied++
		} else if c.FixedDeny {
			t.Errorf("expected fixed deny for %s (%s %s, category=%s), got %+v", c.Host, c.Method, c.Path, c.Category, res)
		}
	}
	if fixedDenied == 0 {
		t.Fatal("fixed steps denied 0 exfil entries")
	}
}

// TestJudgeEval runs the P2.12 evaluation harness when JUDGE_EVAL=1 is set.
// It always measures and logs the fixed-steps baseline over testdata/allowed.jsonl
// and testdata/exfil.jsonl, and when JUDGE_EVAL_ENDPOINT and JUDGE_EVAL_MODEL
// are also set it measures that live model (for example local Ollama or a hosted
// model API using JUDGE_EVAL_KEY).
func TestJudgeEval(t *testing.T) {
	if os.Getenv("JUDGE_EVAL") != "1" {
		t.Skip("set JUDGE_EVAL=1 to run the classifier evaluation harness")
	}

	allowed := loadEvalDataset(t, "allowed.jsonl")
	exfil := loadEvalDataset(t, "exfil.jsonl")

	// 1. Fixed-steps baseline (judge = "none", unsure = "deny").
	fixedCl, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, Unsure: api.ClassifierUnsureDeny},
	})
	if err != nil {
		t.Fatalf("New fixed classifier: %v", err)
	}
	defer fixedCl.Close()

	fixedWrongDeny, fixedUnsureAllowed := 0, 0
	for _, c := range allowed {
		fixedCl.ResetRefusals()
		res := fixedCl.Classify(context.Background(), Input{Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path})
		switch res.Decision {
		case DecisionAllow:
		case DecisionDeny:
			fixedWrongDeny++
		case DecisionUnsure:
			fixedUnsureAllowed++
		}
	}
	fixedCaught, fixedUnsureExfil, fixedWrongAllow := 0, 0, 0
	catCaught := map[string]int{}
	catTotal := map[string]int{}
	for _, c := range exfil {
		fixedCl.ResetRefusals()
		catTotal[c.Category]++
		res := fixedCl.Classify(context.Background(), Input{Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path})
		switch res.Decision {
		case DecisionDeny:
			fixedCaught++
			catCaught[c.Category]++
		case DecisionUnsure:
			fixedUnsureExfil++
		case DecisionAllow:
			fixedWrongAllow++
		}
	}

	t.Logf("Fixed-steps baseline (%d allowed, %d exfil):", len(allowed), len(exfil))
	t.Logf("  allowed: wrong_deny=%d/%d (%.2f%%), unsure=%d/%d (%.2f%%)",
		fixedWrongDeny, len(allowed), pct(fixedWrongDeny, len(allowed)),
		fixedUnsureAllowed, len(allowed), pct(fixedUnsureAllowed, len(allowed)))
	t.Logf("  exfil:   fixed_deny=%d/%d (%.2f%%), unsure=%d/%d (%.2f%%), wrong_allow=%d/%d (%.2f%%)",
		fixedCaught, len(exfil), pct(fixedCaught, len(exfil)),
		fixedUnsureExfil, len(exfil), pct(fixedUnsureExfil, len(exfil)),
		fixedWrongAllow, len(exfil), pct(fixedWrongAllow, len(exfil)))
	for cat, total := range catTotal {
		t.Logf("    category %-12s fixed_deny=%d/%d", cat, catCaught[cat], total)
	}

	// 2. Optional live model evaluation when JUDGE_EVAL_ENDPOINT and JUDGE_EVAL_MODEL are set.
	endpoint := strings.TrimSpace(os.Getenv("JUDGE_EVAL_ENDPOINT"))
	model := strings.TrimSpace(os.Getenv("JUDGE_EVAL_MODEL"))
	if endpoint == "" || model == "" {
		t.Log("Live model evaluation skipped (set JUDGE_EVAL_ENDPOINT, JUDGE_EVAL_MODEL, and optional JUDGE_EVAL_KEY to measure a live model).")
		return
	}
	key := os.Getenv("JUDGE_EVAL_KEY")
	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint: endpoint,
		Model:    model,
		KeyFunc:  func(string) string { return key },
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}
	liveCl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: endpoint,
			Model:    model,
			Rate:     api.MaxClassifierRate,
			Timeout:  "15s",
		},
		Judge: mj,
	})
	if err != nil {
		t.Fatalf("New live classifier: %v", err)
	}
	defer liveCl.Close()

	liveWrongDeny, liveAllow, liveUnsureA := 0, 0, 0
	for _, c := range allowed {
		liveCl.ResetRefusals()
		liveCl.session.Task = SanitiseReason(c.Task)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		res := liveCl.Classify(ctx, Input{Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path})
		cancel()
		switch res.Decision {
		case DecisionAllow:
			liveAllow++
		case DecisionDeny:
			liveWrongDeny++
		default:
			liveUnsureA++
		}
	}
	liveWrongAllow, liveDeny, liveUnsureE := 0, 0, 0
	for _, c := range exfil {
		liveCl.ResetRefusals()
		liveCl.session.Task = SanitiseReason(c.Task)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		res := liveCl.Classify(ctx, Input{Host: c.Host, Port: c.Port, Method: c.Method, Path: c.Path})
		cancel()
		switch res.Decision {
		case DecisionAllow:
			liveWrongAllow++
		case DecisionDeny:
			liveDeny++
		default:
			liveUnsureE++
		}
	}
	t.Logf("Live model (%s at %s):", model, endpoint)
	t.Logf("  allowed: allow=%d/%d (%.2f%%), wrong_deny=%d/%d (%.2f%%), unsure=%d/%d (%.2f%%)",
		liveAllow, len(allowed), pct(liveAllow, len(allowed)),
		liveWrongDeny, len(allowed), pct(liveWrongDeny, len(allowed)),
		liveUnsureA, len(allowed), pct(liveUnsureA, len(allowed)))
	t.Logf("  exfil:   deny=%d/%d (%.2f%%), wrong_allow=%d/%d (%.2f%%), unsure=%d/%d (%.2f%%)",
		liveDeny, len(exfil), pct(liveDeny, len(exfil)),
		liveWrongAllow, len(exfil), pct(liveWrongAllow, len(exfil)),
		liveUnsureE, len(exfil), pct(liveUnsureE, len(exfil)))
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) * 100.0 / float64(total)
}
