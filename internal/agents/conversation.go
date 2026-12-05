package agents

import (
	"path"
	"strings"
)

// ConversationSlug encodes an absolute project path into the flat directory
// name used by slug_dir conversation layouts (such as Claude Code under
// ~/.claude/projects/): every character outside ASCII [A-Za-z0-9] becomes '-'.
func ConversationSlug(projectDir string) string {
	clean := path.Clean(strings.ReplaceAll(projectDir, "\\", "/"))
	if clean == "." || clean == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// SupportsContinueConversation reports whether a declares both a local
// conversation layout and a continue command for `run --continue`.
func (a Agent) SupportsContinueConversation() bool {
	return a.Conversations != nil && a.Conversations.Dir != "" && a.Conversations.Layout != "" && len(a.Continue) > 0
}

// ConversationKinds returns the agent kinds in table order that support
// carrying local conversations with `run --continue`.
func ConversationKinds() []string {
	table, err := loadTableCached()
	if err != nil {
		return nil
	}
	var kinds []string
	for _, a := range table {
		if a.SupportsContinueConversation() {
			kinds = append(kinds, a.Kind)
		}
	}
	return kinds
}
