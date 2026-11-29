package bundle

import (
	"context"
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
)

// HostValues gathers the private values learned from a host entry and its
// doctor report, to merge into RedactText.
func HostValues(h *client.Host, info *client.HostInfo) Values {
	var v Values
	if h != nil {
		v.Hosts = append(v.Hosts, h.Name, h.SSH)
		if h.Machine != nil && !strings.Contains(h.Machine.ID, "/") {
			v.Hosts = append(v.Hosts, h.Machine.ID)
		}
	}
	if info != nil {
		if info.Hostname != "" {
			v.Hosts = append(v.Hosts, info.Hostname)
			if short, _, ok := strings.Cut(info.Hostname, "."); ok {
				v.Hosts = append(v.Hosts, short)
			}
		}
		if info.User != "" {
			v.Users = append(v.Users, info.User)
		}
		if info.Sandbox != nil && info.Sandbox.User != "" {
			v.Users = append(v.Users, info.Sandbox.User)
		}
	}
	return v
}

// RedactText replaces private values known on this computer (hosts.toml,
// local ssh -G values, laptop hostname/user/home, plus extra) in text using
// the same Scrubber and post-scrub Check as debug bundles. Nothing is uploaded.
//
// If any line still triggers the post-scrub Check after replacement, that line
// is replaced with a placeholder so no detected private value leaks.
func RedactText(ctx context.Context, text string, extra Values) (string, []Count, []string) {
	vals := laptopValues()
	notes := collectConfigValues(ctx, &vals)
	vals.Hosts = append(vals.Hosts, extra.Hosts...)
	vals.Laptop = append(vals.Laptop, extra.Laptop...)
	vals.Users = append(vals.Users, extra.Users...)
	vals.Homes = append(vals.Homes, extra.Homes...)
	vals.Sessions = append(vals.Sessions, extra.Sessions...)
	vals.Folders = append(vals.Folders, extra.Folders...)
	vals.Keys = append(vals.Keys, extra.Keys...)

	s := NewScrubber(vals)
	out := s.Scrub([]byte(text))
	if k := s.Check(out); k != "" {
		out, notes = omitLeakingLines(s, out, notes)
	}
	return string(out), s.Counts(), notes
}

func omitLeakingLines(s *Scrubber, scrubbed []byte, notes []string) ([]byte, []string) {
	lines := strings.Split(string(scrubbed), "\n")
	omitted := 0
	for i, line := range lines {
		if k := s.Check([]byte(line)); k != "" {
			lines[i] = "(line omitted by redaction check: still held " + kindText[k].a + ")"
			omitted++
		}
	}
	res := []byte(strings.Join(lines, "\n"))
	if k := s.Check(res); k != "" {
		notes = append(notes, "the redaction check still found "+kindText[k].a+" after scrubbing")
		return []byte("(report omitted by redaction check: still held " + kindText[k].a + ")\n"), notes
	}
	if omitted > 0 {
		notes = append(notes, "one or more lines were omitted because they still held a private value after redaction")
	}
	return res, notes
}
