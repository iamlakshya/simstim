package wall

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestProbeHelpers(t *testing.T) {
	files := map[string][]byte{
		"/ok-int":  []byte("  42 \n"),
		"/bad-int": []byte("not-a-number\n"),
		"/blank":   []byte("   \n"),
	}
	read := func(p string) ([]byte, error) {
		b, ok := files[p]
		if !ok {
			return nil, errors.New("missing")
		}
		return b, nil
	}

	if got := ReadString(nil, "/ok-int"); got != "" {
		t.Fatalf("ReadString(nil) = %q, want empty", got)
	}
	if got := ReadString(read, "/missing"); got != "" {
		t.Fatalf("ReadString(missing) = %q, want empty", got)
	}
	if v, ok := ReadInt(read, "/ok-int"); !ok || v != 42 {
		t.Fatalf("ReadInt(/ok-int) = (%d, %v), want (42, true)", v, ok)
	}
	if _, ok := ReadInt(read, "/bad-int"); ok {
		t.Fatal("ReadInt(/bad-int) succeeded, want false")
	}
	if _, ok := ReadInt(read, "/blank"); ok {
		t.Fatal("ReadInt(/blank) succeeded, want false")
	}
	if !ReadIntEquals(read, "/ok-int", 42) || ReadIntEquals(read, "/ok-int", 7) {
		t.Fatal("ReadIntEquals returned wrong result")
	}
	if got := FirstNonEmptyLine("\n  \n  first line  \nsecond\n"); got != "first line" {
		t.Fatalf("FirstNonEmptyLine = %q, want %q", got, "first line")
	}
	if got := FirstNonEmptyLine(" \n\t\n "); got != "" {
		t.Fatalf("FirstNonEmptyLine(blank) = %q, want empty", got)
	}

	c1 := UserNSSysctlConfPath("user.max_user_namespaces")
	c2 := UserNSSysctlConfPath("kernel.unprivileged_userns_clone")
	c3 := UserNSSysctlConfPath("custom.key_name")
	if c1 == c2 || !strings.HasSuffix(c1, "-userns-max.conf") || !strings.HasSuffix(c2, "-userns-clone.conf") || !strings.HasSuffix(c3, "-custom-key-name.conf") {
		t.Fatalf("unexpected sysctl conf paths: %q %q %q", c1, c2, c3)
	}
	fix := UserNSSysctlFix("user.max_user_namespaces", "15000")
	if !strings.Contains(fix, "user.max_user_namespaces = 15000") || !strings.Contains(fix, c1) {
		t.Fatalf("UserNSSysctlFix = %q, want key=val and %q", fix, c1)
	}

	rel := KernelRelease()
	if runtime.GOOS == "linux" && rel == "" {
		t.Fatal("KernelRelease() = empty on Linux")
	}
	if runtime.GOOS != "linux" && rel != "" {
		t.Fatalf("KernelRelease() = %q on non-Linux, want empty", rel)
	}
}
