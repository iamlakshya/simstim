package launch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// RejectDuplicateJSONObjectKeys checks that raw is a single JSON object whose
// keys at every nesting level are canonical lower-case ASCII ([a-z0-9_]) with
// no exact or case-folded duplicates. Enforcing lower-case ASCII keys before
// encoding/json.Decoder prevents case-insensitive or Unicode-folded field
// shadowing (such as "Op" or "\u017fession") from bypassing strict parsing.
func RejectDuplicateJSONObjectKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON token: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("expected a JSON object")
	}
	if err := checkUniqueObjectKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing tokens")
	}
	return nil
}

func isCanonicalLowerASCIIKey(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func checkUniqueObjectKeys(dec *json.Decoder) error {
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON key: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("expected object key")
		}
		if !isCanonicalLowerASCIIKey(key) {
			return fmt.Errorf("non-canonical JSON field %q", key)
		}
		folded := strings.ToLower(key)
		if _, dup := seen[folded]; dup {
			return fmt.Errorf("duplicate JSON field %q", key)
		}
		seen[folded] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON value: %w", err)
		}
		if d, ok := valTok.(json.Delim); ok {
			if err := skipOrCheckComposite(dec, d); err != nil {
				return err
			}
		}
	}
	end, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON object end: %w", err)
	}
	if d, ok := end.(json.Delim); !ok || d != '}' {
		return errors.New("unterminated JSON object")
	}
	return nil
}

func skipOrCheckComposite(dec *json.Decoder, open json.Delim) error {
	if open == '{' {
		return checkUniqueObjectKeys(dec)
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON element: %w", err)
		}
		if d, ok := tok.(json.Delim); ok {
			if err := skipOrCheckComposite(dec, d); err != nil {
				return err
			}
		}
	}
	end, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON array end: %w", err)
	}
	if d, ok := end.(json.Delim); !ok || d != ']' {
		return errors.New("unterminated JSON array")
	}
	return nil
}
