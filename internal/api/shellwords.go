package api

import (
	"bytes"
	"errors"
	"fmt"
)

// SplitShellWords splits s on unescaped whitespace, handling backslash escapes
// and single/double quotes. It returns an error on unclosed quotes or a
// trailing unescaped backslash.
func SplitShellWords(s string) ([]string, error) {
	var out []string
	var cur bytes.Buffer
	var quote rune
	esc, have := false, false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc, have = false, true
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
	if esc {
		return nil, errors.New("trailing backslash escape")
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote", quote)
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}
