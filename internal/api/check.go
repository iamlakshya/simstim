package api

import "strings"

// CheckSlug turns a human label or identifier into a stable lowercase
// kebab-case fragment containing only ASCII letters, digits and hyphens.
func CheckSlug(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	dash := false
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteByte(c + ('a' - 'A'))
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteByte(c)
		default:
			dash = true
		}
	}
	return b.String()
}

// DefaultCheckID returns c.ID when set, or derives the matching stable check ID
// from c.Name (and c.Detail for legacy checks emitted by older host helpers).
func DefaultCheckID(c Check) string {
	if id := strings.TrimSpace(c.ID); id != "" {
		return id
	}
	switch c.Name {
	case "runtime pin":
		if fields := strings.Fields(c.Detail); len(fields) > 0 {
			if slug := CheckSlug(fields[0]); slug != "" {
				return "runtime-pin-" + slug
			}
		}
		return "runtime-pin"
	case "advisory":
		if strings.Contains(c.Detail, "running sessions") {
			return "session-advisory"
		}
		return "runtime-advisory"
	}
	if id := CheckSlug(c.Name); id != "" {
		return id
	}
	return "check"
}
