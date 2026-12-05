package api

import (
	"bytes"
	"errors"
	"fmt"
)

// SplitShellWords splits s on unescaped ASCII whitespace using POSIX shell
// quoting rules (single quotes, double quotes and backslash escapes, including
// backslash-newline line continuations). Inside double quotes a backslash
// escapes only $, `, ", \ and newline; before any other character it is kept
// verbatim. It returns an error on unclosed quotes or a trailing unescaped
// backslash.
func SplitShellWords(s string) ([]string, error) {
	var out []string
	var cur bytes.Buffer
	var quote rune
	esc, have := false, false
	for _, r := range s {
		switch {
		case esc:
			esc = false
			if r == '\n' {
				continue
			}
			if quote == '"' && !isDoubleQuoteEscapable(r) {
				cur.WriteByte('\\')
			}
			cur.WriteRune(r)
			have = true
		case r == '\\' && quote != '\'':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, have = r, true
		case r == ' ' || r == '\n' || r == '\t' || r == '\r':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote", quote)
	}
	if esc {
		return nil, errors.New("trailing backslash escape")
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

func isDoubleQuoteEscapable(r rune) bool {
	return r == '$' || r == '`' || r == '"' || r == '\\'
}
