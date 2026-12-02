package engine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

type stubProvider struct {
	name    string
	openErr error
	opened  int
}

func (p *stubProvider) Name() string { return p.name }

func (p *stubProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, nil
}

func (p *stubProvider) Open(client.Host) (client.Lifecycle, error) {
	p.opened++
	return nil, p.openErr
}

func TestEngineIsolationAndInjectedProviders(t *testing.T) {
	t.Parallel()
	dir1, dir2 := t.TempDir(), t.TempDir()
	now1 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	now2 := time.Date(2026, 11, 29, 11, 0, 0, 0, time.UTC)

	p1 := &stubProvider{name: "alpha", openErr: errors.New("alpha-open")}
	p2 := &stubProvider{name: "beta", openErr: errors.New("beta-open")}

	e1 := New(Deps{
		Store:     client.NewStore(client.Roots{ConfigDir: filepath.Join(dir1, "cfg"), StateDir: filepath.Join(dir1, "state")}),
		Providers: []provider.Provider{p1},
		Clock:     func() time.Time { return now1 },
	})
	e2 := New(Deps{
		Store:     client.NewStore(client.Roots{ConfigDir: filepath.Join(dir2, "cfg"), StateDir: filepath.Join(dir2, "state")}),
		Providers: []provider.Provider{p2},
		Clock:     func() time.Time { return now2 },
	})

	if !e1.Now().Equal(now1) || !e2.Now().Equal(now2) {
		t.Fatalf("clocks = (%v, %v), want (%v, %v)", e1.Now(), e2.Now(), now1, now2)
	}
	if _, err := e1.Provider("alpha"); err != nil {
		t.Fatalf("e1.Provider(alpha): %v", err)
	}
	var ee *Error
	if _, err := e1.Provider("beta"); !errors.As(err, &ee) || ee.Code != "provider_not_found" || ee.ExitCode() != 3 {
		t.Fatalf("e1.Provider(beta) = %v, want provider_not_found (exit 3)", err)
	}
	if _, err := e2.OpenMachine(client.Host{Name: "h", Machine: &client.Machine{Provider: "beta", ID: "b1"}}); !errors.Is(err, p2.openErr) {
		t.Fatalf("e2.OpenMachine(beta) = %v, want %v", err, p2.openErr)
	}
	if _, err := e2.OpenMachine(client.Host{Name: "h", Machine: &client.Machine{Provider: "alpha", ID: "a1"}}); !errors.As(err, &ee) || ee.Code != "unknown_provider" {
		t.Fatalf("e2.OpenMachine(alpha) = %v, want unknown_provider", err)
	}
	if _, err := e1.OpenMachine(client.Host{Name: "plain"}); !errors.As(err, &ee) || ee.Code != "not_created" || ee.ExitCode() != 2 {
		t.Fatalf("e1.OpenMachine(plain) = %v, want not_created (exit 2)", err)
	}
}

func TestObserverAndNeedsAnswer(t *testing.T) {
	t.Parallel()
	obs := SafeObserver(nil)
	obs.Step(Step{ID: "noop", State: StepDone, Message: "ok"})

	// Keep prompt returns its default without error.
	setupPrompt := MustPrompt(PromptIDSetupScript)
	ans, err := obs.Ask(context.Background(), Question{
		Prompt: setupPrompt,
		Text:   "Run setup?",
		Need:   "a choice for the setup script",
	})
	if err != nil || !ans.UsedDefault || ans.Confirmed != setupPrompt.Default {
		t.Fatalf("keep prompt = (%+v, %v), want default without error", ans, err)
	}

	// Non-keep prompt fails with *NeedsAnswer carrying both Flag and Field.
	_, err = obs.Ask(context.Background(), Question{
		Prompt: MustPrompt(PromptIDHostRmDestroy),
		Text:   "Destroy box?",
		Need:   "confirmation to destroy box",
		Target: "box",
	})
	var na *NeedsAnswer
	if !errors.As(err, &na) {
		t.Fatalf("err = %T (%v), want *NeedsAnswer", err, err)
	}
	if na.Flag != "--confirm" || na.Field != "confirm" {
		t.Fatalf("NeedsAnswer Flag=%q Field=%q, want --confirm / confirm", na.Flag, na.Field)
	}
	var ee *Error
	if !errors.As(err, &ee) {
		t.Fatalf("errors.As(*Error) failed on *NeedsAnswer")
	}
	if ee.ExitCode() != 4 || ee.Kind != client.KindNeedsAnswer || ee.Code != "needs_answer" {
		t.Fatalf("projected EngineError = %+v", ee)
	}
	se := ee.SchemaError()
	if se.Exit != 4 || se.Kind != "needs_answer" || !strings.Contains(se.Try, brand.Name+" host rm --confirm box") {
		t.Fatalf("SchemaError = %+v", se)
	}
	var payload NeedsAnswerData
	if err := json.Unmarshal(se.Data, &payload); err != nil {
		t.Fatalf("unmarshal NeedsAnswerData: %v", err)
	}
	if payload.QuestionID != PromptIDHostRmDestroy || payload.Field != "confirm" || payload.Flag != "--confirm" || payload.Target != "box" {
		t.Fatalf("NeedsAnswerData = %+v", payload)
	}
}

func TestFuncObserver(t *testing.T) {
	t.Parallel()
	var steps []Step
	obs := FuncObserver{
		OnStep: func(s Step) { steps = append(steps, s) },
		OnAsk: func(_ context.Context, q Question) (Answer, error) {
			return Answer{Confirmed: true, Text: q.Target}, nil
		},
	}
	obs.Step(Step{ID: "host.pin", State: StepRunning, Message: "pinning"})
	ans, err := obs.Ask(context.Background(), Question{Prompt: MustPrompt(PromptIDInstallHelper), Target: "box"})
	if err != nil || !ans.Confirmed || ans.Text != "box" {
		t.Fatalf("Ask = (%+v, %v)", ans, err)
	}
	if len(steps) != 1 || steps[0].ID != "host.pin" {
		t.Fatalf("steps = %+v", steps)
	}
}

func TestFromErrorNormalisesClientAndContextErrors(t *testing.T) {
	t.Parallel()
	ue := &client.UserError{Msg: "bad flag", Hint: "try help", Code: "bad_value", Kind: client.KindUsage}
	ee := FromError(ue)
	if ee.Code != "bad_value" || ee.ExitCode() != 2 || ee.Try.FormatCLI() != "try help" {
		t.Fatalf("FromError(UserError) = %+v", ee)
	}
	if ce := FromError(context.Canceled); ce.Code != "cancelled" || ce.ExitCode() != 130 {
		t.Fatalf("FromError(Canceled) = %+v", ce)
	}
	if cl := FromError(client.ErrClosed); cl.Code != "closed" || cl.ExitCode() != 1 {
		t.Fatalf("FromError(ErrClosed) = %+v", cl)
	}
	if ue2 := ee.ToUserError(); ue2.Code != "bad_value" || ue2.Hint != "try help" {
		t.Fatalf("ToUserError = %+v", ue2)
	}
}

func TestPromptTableIntegrity(t *testing.T) {
	t.Parallel()
	snake := regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	seenID := map[string]bool{}
	validKind := map[AnswerKind]bool{
		AnswerBool:   true,
		AnswerString: true,
		AnswerChoice: true,
		AnswerList:   true,
	}
	rows := Prompts()
	if len(rows) == 0 {
		t.Fatal("Prompts() is empty")
	}
	for _, p := range rows {
		if p.ID == "" {
			t.Errorf("prompt %+v has empty ID", p)
		}
		if seenID[p.ID] {
			t.Errorf("duplicate prompt ID %q", p.ID)
		}
		seenID[p.ID] = true
		if p.Command == "" || (p.Flag == "" && !p.Keep) {
			t.Errorf("prompt %q missing Command or Flag: %+v", p.ID, p)
		}
		if !snake.MatchString(p.Field) {
			t.Errorf("prompt %q has non-snake_case Field %q", p.ID, p.Field)
		}
		if !validKind[p.AnswerKind] {
			t.Errorf("prompt %q has invalid AnswerKind %q", p.ID, p.AnswerKind)
		}
		if got, ok := FindPrompt(p.ID); !ok || got != p {
			t.Errorf("FindPrompt(%q) = (%+v, %v), want %+v", p.ID, got, ok, p)
		}
	}
	wantRootPrompts := map[string]AnswerKind{
		PromptIDAddRootStep:           AnswerChoice,
		PromptIDAddRootStepConfirm:    AnswerString,
		PromptIDHostRmRootStep:        AnswerChoice,
		PromptIDHostRmRootStepRun:     AnswerBool,
		PromptIDHostRmRootStepConfirm: AnswerString,
	}
	for id, wantKind := range wantRootPrompts {
		got, ok := FindPrompt(id)
		if !ok {
			t.Errorf("FindPrompt(%q) = false, want registered prompt", id)
			continue
		}
		if got.AnswerKind != wantKind {
			t.Errorf("prompt %q AnswerKind = %q, want %q", id, got.AnswerKind, wantKind)
		}
	}

	// Returned slices and values are defensive copies; mutating them never alters the registry.
	rows[0].Flag = "--mutated"
	fresh := MustPrompt(rows[0].ID)
	if fresh.Flag == "--mutated" {
		t.Fatalf("mutating Prompts() slice altered canonical prompt %q", rows[0].ID)
	}
}

func TestExitCodeMatchesClientKindIncludingTimeout(t *testing.T) {
	t.Parallel()
	cases := []struct {
		kind client.Kind
		want int
	}{
		{client.KindFailed, 1},
		{client.KindUsage, 2},
		{client.KindNotFound, 3},
		{client.KindNeedsAnswer, 4},
		{client.KindRefused, 5},
		{client.KindTimeout, 124},
		{client.KindCancelled, 130},
	}
	for _, tc := range cases {
		if got := ExitCode(tc.kind); got != tc.want {
			t.Errorf("ExitCode(%v) = %d, want %d", tc.kind, got, tc.want)
		}
		ee := &Error{Code: "test", Kind: tc.kind, Message: "msg"}
		if got := ee.ExitCode(); got != tc.want {
			t.Errorf("Error.ExitCode(%v) = %d, want %d", tc.kind, got, tc.want)
		}
		if got := ee.SchemaError().Exit; got != tc.want {
			t.Errorf("SchemaError(%v).Exit = %d, want %d", tc.kind, got, tc.want)
		}
	}
}

func TestErrorAsPreservesOuterOverridesOverWrappedUserError(t *testing.T) {
	t.Parallel()
	inner := &client.UserError{
		Msg:  "inner failure",
		Hint: "inner hint",
		Code: "inner_code",
		Kind: client.KindNotFound,
	}
	outer := &Error{
		Code:    "outer_code",
		Kind:    client.KindFailed,
		Message: "outer contextual message",
		Try:     Try{Text: "Run the outer fix."},
		Err:     inner,
	}
	var ue *client.UserError
	if !errors.As(outer, &ue) {
		t.Fatal("errors.As(outer, &ue) = false, want true")
	}
	if ue.Code != "outer_code" || ue.Kind != client.KindFailed || ue.Msg != "outer contextual message" || ue.Hint != "Run the outer fix." {
		t.Fatalf("errors.As returned inner/wrong UserError: %+v", ue)
	}
}

func TestNeedsAnswerUsesRetryAndQuotesFallbackTarget(t *testing.T) {
	t.Parallel()
	// Complete Retry takes precedence over Prompt.Command + Flag.
	na := NewNeedsAnswer(Question{
		Prompt: MustPrompt(PromptIDHostRmDestroy),
		Need:   "confirmation to delete box",
		Target: "box",
		Retry:  Try{Action: "host rm", Args: []string{"box", "--destroy", "--confirm", "box"}},
	})
	if want := brand.Name + " host rm box --destroy --confirm box"; na.Try.FormatCLI() != want {
		t.Fatalf("Retry Try = %q, want %q", na.Try.FormatCLI(), want)
	}

	// Fallback quotes shell metacharacters in Target.
	naQuoted := NewNeedsAnswer(Question{
		Prompt: MustPrompt(PromptIDHostRmDestroy),
		Need:   "confirmation",
		Target: "box; id",
	})
	if want := brand.Name + " host rm --confirm 'box; id'"; naQuoted.Try.FormatCLI() != want {
		t.Fatalf("quoted fallback Try = %q, want %q", naQuoted.Try.FormatCLI(), want)
	}

	// OpenMachine quotes unsafe host names in its Try hint.
	e := New(Deps{})
	_, err := e.OpenMachine(client.Host{Name: "bad; id"})
	var ee *Error
	if !errors.As(err, &ee) || !strings.Contains(ee.Try.FormatCLI(), "'bad; id'") {
		t.Fatalf("OpenMachine Try = %v, want quoted host name", err)
	}
}
