package stdioapi

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

type countingItem struct {
	count *int
	pad   string
}

func (c countingItem) MarshalJSON() ([]byte, error) {
	*c.count++
	return json.Marshal(struct {
		Pad string `json:"pad"`
	}{Pad: c.pad})
}

func TestLineWriterEncodeJSONBoundsSliceEncodingEarly(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("a", 1000)
	lw := &lineWriter{w: io.Discard, maxBytes: 4096}

	for _, wrap := range []bool{false, true} {
		count := 0
		items := make([]countingItem, 500)
		for i := range items {
			items[i] = countingItem{count: &count, pad: pad}
		}
		var payload any = items
		if wrap {
			payload = rpcResponse{JSONRPC: jsonRPCVersion, ID: json.RawMessage("1"), Result: items}
		}
		_, err := lw.encodeJSON(payload)
		if !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("wrap=%v encodeJSON err = %v, want errResponseTooLarge", wrap, err)
		}
		if count >= 20 {
			t.Fatalf("wrap=%v marshalled %d of 500 items before hitting 4096-byte limit, want early stop", wrap, count)
		}
	}

	// Verify unclean Unicode runes are still JSON-escaped identically to api.JSONSafe.
	line, err := lw.encodeJSON(rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      json.RawMessage("1"),
		Result:  []string{"ok \u202e"},
	})
	if err != nil {
		t.Fatalf("encodeJSON safe escaping: %v", err)
	}
	if !strings.Contains(string(line), `\u202e`) {
		t.Fatalf("encodeJSON did not escape bidi control rune: %q", string(line))
	}
}
