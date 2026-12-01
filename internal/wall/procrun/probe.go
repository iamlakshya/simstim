package procrun

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// ReadString reads path via readFile, returning "" on error or nil reader.
func ReadString(readFile func(string) ([]byte, error), path string) string {
	if readFile == nil {
		return ""
	}
	b, err := readFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// ReadInt parses a trimmed integer from path via readFile.
func ReadInt(readFile func(string) ([]byte, error), path string) (int, bool) {
	s := strings.TrimSpace(ReadString(readFile, path))
	if s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// ReadIntEquals reports whether path holds integer want.
func ReadIntEquals(readFile func(string) ([]byte, error), path string, want int) bool {
	v, ok := ReadInt(readFile, path)
	return ok && v == want
}

// FirstNonEmptyLine returns the first non-blank trimmed line in s.
func FirstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

// UserNSSysctlConfPath returns a key-specific drop-in file under /etc/sysctl.d/
// so applying separate sysctl fixes never overwrites an earlier setting.
func UserNSSysctlConfPath(key string) string {
	var suffix string
	switch key {
	case "user.max_user_namespaces":
		suffix = "userns-max"
	case "kernel.unprivileged_userns_clone":
		suffix = "userns-clone"
	default:
		var sb strings.Builder
		for _, r := range key {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				sb.WriteRune(r)
			} else {
				sb.WriteByte('-')
			}
		}
		suffix = strings.Trim(sb.String(), "-")
		if suffix == "" {
			suffix = "userns"
		}
	}
	return "/etc/sysctl.d/50-" + brand.Name + "-" + suffix + ".conf"
}

// UserNSSysctlFix returns the one-time sudo command that persists key=val in
// its own /etc/sysctl.d/ drop-in file and loads it with sysctl -p.
func UserNSSysctlFix(key, val string) string {
	conf := UserNSSysctlConfPath(key)
	return fmt.Sprintf("sudo sh -c 'printf \"%s = %s\\n\" > %s && sysctl -p %s'", key, val, conf, conf)
}
