package main

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/schema"
)

// The agents page says how a session comes back without a usable ID: with
// its own command when it has one, else with the agent's continue command.
// It also explains the forms of the rules in its table.
func TestAgentsPageSaysWhatComesBack(t *testing.T) {
	raw, err := agentsPage()
	if err != nil {
		t.Fatalf("agentsPage: %v", err)
	}
	page := string(raw)
	for _, want := range []string{
		"Without a usable ID, a session with a command of its own runs that command again. Any other session runs the agent's continue command.",
		"unless the session's own command holds the same argument, with the same values.",
		"`--flag=...` takes a list of values",
		"`key!=a|b` is that key with any value but these",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the agents page lacks %q", want)
		}
	}
}

func TestSchemasPageListsEverySchema(t *testing.T) {
	raw, err := schemasPage()
	if err != nil {
		t.Fatalf("schemasPage: %v", err)
	}
	page := string(raw)
	for _, entry := range schema.Registry() {
		if !strings.Contains(page, "## `"+entry.Name+"`") {
			t.Errorf("schemas page missing section for %q", entry.Name)
		}
		if !strings.Contains(page, entry.ID()) {
			t.Errorf("schemas page missing $id %q for %q", entry.ID(), entry.Name)
		}
	}
	for _, want := range []string{"### `provider_job.host`", "### `alert_event.session`"} {
		if !strings.Contains(page, want) {
			t.Errorf("schemas page missing nested section %q", want)
		}
	}
}
