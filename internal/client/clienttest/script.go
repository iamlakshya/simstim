// Package clienttest has fakes for tests of code that reaches hosts: a
// transport that serves a small bridge in the same process, and a machine
// whose lifecycle is kept in memory. Only tests import it.
package clienttest

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// WriteScript writes an executable script at path, for a test to run as a
// fake program. Another process writes it, so this one never holds the
// file open for writing: a process that this one starts at that moment
// would keep the open file, and the script's exec would fail with "text
// file busy".
func WriteScript(t testing.TB, path, body string) {
	t.Helper()
	src := path + ".src"
	if err := os.WriteFile(src, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(src) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "cp", src, path).CombinedOutput(); err != nil {
		t.Fatalf("write the script %s: %v: %s", path, err, out)
	}
}
