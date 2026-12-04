package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadEnvFileRejectsOversizedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "huge.env")
	// Exceeds MaxConfigBytes (1 MiB) using short valid lines.
	line := []byte("A=1\n")
	data := bytes.Repeat(line, (MaxConfigBytes/len(line))+16)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	if _, err := ReadEnvFile(p, nil); !errors.As(err, &ue) || ue.Code != "bad_env" {
		t.Fatalf("ReadEnvFile oversized = %v, want bad_env", err)
	}
}
