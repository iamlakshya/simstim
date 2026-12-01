package client

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxSSHConfigDepth = 4
	maxSSHConfigFiles = 64
	maxSSHConfigBytes = 4 << 20
)

// SSHConfigHosts lists the Host aliases in the user's ~/.ssh/config, and in
// the files it includes, without wildcards, in the order they appear.
func SSHConfigHosts() []string {
	return DefaultStore().SSHConfigHosts()
}

// SSHConfigHosts lists the Host aliases in ~/.ssh/config under s's home
// directory, and in the files it includes, without wildcards, in order.
func (s *Store) SSHConfigHosts() []string {
	h := s.HomeDir()
	if h == "" {
		return nil
	}
	st := &sshConfigWalker{
		home:    h,
		seen:    map[string]bool{},
		visited: map[string]bool{},
	}
	st.walk(filepath.Join(h, ".ssh", "config"), 0)
	return st.out
}

type sshConfigWalker struct {
	home    string
	seen    map[string]bool
	visited map[string]bool
	files   int
	out     []string
}

func (w *sshConfigWalker) walk(path string, depth int) {
	if depth > maxSSHConfigDepth || w.files >= maxSSHConfigFiles {
		return
	}
	key := canonicalConfigPath(path)
	if w.visited[key] {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	w.visited[key] = true
	w.files++

	sc := bufio.NewScanner(io.LimitReader(f, maxSSHConfigBytes))
	for sc.Scan() {
		if w.files >= maxSSHConfigFiles {
			return
		}
		w.handleLine(sc.Text(), depth)
	}
}

func (w *sshConfigWalker) handleLine(raw string, depth int) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	// "Host a b", "Host=a" and "Host = a" are all valid.
	fields := strings.Fields(strings.Replace(line, "=", " ", 1))
	if len(fields) == 0 {
		return
	}
	switch strings.ToLower(fields[0]) {
	case "host":
		w.addHosts(fields[1:])
	case "include":
		w.followIncludes(fields[1:], depth)
	}
}

func (w *sshConfigWalker) addHosts(hosts []string) {
	for _, h := range hosts {
		if !strings.ContainsAny(h, "*?!") && !w.seen[h] {
			w.seen[h] = true
			w.out = append(w.out, h)
		}
	}
}

func (w *sshConfigWalker) followIncludes(patterns []string, depth int) {
	for _, p := range patterns {
		if w.files >= maxSSHConfigFiles {
			return
		}
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			p = filepath.Join(w.home, rest)
		} else if !filepath.IsAbs(p) {
			p = filepath.Join(w.home, ".ssh", p)
		}
		matches, _ := filepath.Glob(p)
		for _, m := range matches {
			if w.files >= maxSSHConfigFiles {
				return
			}
			w.walk(m, depth+1)
		}
	}
}

func canonicalConfigPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}
