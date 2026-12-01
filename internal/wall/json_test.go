package wall

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAndReadJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	type payload struct {
		Name string `json:"name"`
		N    int    `json:"n"`
	}
	want := payload{Name: "alpha", N: 42}
	if err := WriteJSONAtomic(filepath.Join(dir, "spec.json"), want, 0o600); err != nil {
		t.Fatalf("WriteJSONAtomic: %v", err)
	}
	var got payload
	if err := ReadJSON(dir, "spec.json", &got); err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if got != want {
		t.Fatalf("ReadJSON = %+v, want %+v", got, want)
	}
}

func TestReadJSONRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("a"), MaxJSONReadBytes+64)...)
	big = append(big, []byte(`"}`)...)
	if err := os.WriteFile(filepath.Join(dir, "big.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	var dst map[string]string
	err := ReadJSON(dir, "big.json", &dst)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("ReadJSON(oversized) = %v, want size-limit error", err)
	}
}
