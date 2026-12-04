package client

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestInstallScriptShellPathHints(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("install.sh supports macOS and Linux")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	work := t.TempDir()
	keyPath, signerLine := makeTestReleaseSigner(t, work, "inst")

	const ver = "0.9.9"
	const tag = "v0.9.9"
	archiveName := fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, runtime.GOOS, runtime.GOARCH)
	archiveBytes := makeUpgradeTarGz(t, map[string][]byte{
		brand.Name: []byte("#!/bin/sh\necho ok\n"),
	})
	sumHex := sha256.Sum256(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sumHex[:]), archiveName))
	sigBytes := signTestChecksums(t, keyPath, sumsBytes)

	files := map[string][]byte{
		archiveName:         archiveBytes,
		"checksums.txt":     sumsBytes,
		"checksums.txt.sig": sigBytes,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if b, ok := files[name]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bashRC := "~/.bashrc"
	if runtime.GOOS == "darwin" {
		bashRC = "~/.bash_profile"
	}

	runInstall := func(t *testing.T, home, installDir, shellPath, extraPath string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "sh", scriptPath)
		pathEnv := os.Getenv("PATH")
		if extraPath != "" {
			pathEnv = extraPath + string(os.PathListSeparator) + pathEnv
		}
		cmd.Env = []string{
			"PATH=" + pathEnv,
			"HOME=" + home,
			"SHELL=" + shellPath,
			"INSTALL_DIR=" + installDir,
			"VERSION=" + tag,
			"BASE_URL=" + srv.URL,
			"SIGNERS=" + signerLine,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh (SHELL=%q dir=%q): %v\n%s", shellPath, installDir, err, out)
		}
		return string(out)
	}

	fakeHome := filepath.Join(work, "home")
	defaultDir := filepath.Join(fakeHome, ".local", "bin")

	for _, tc := range []struct {
		name  string
		shell string
		wants []string
	}{
		{"fish", "/usr/bin/fish", []string{"fish_add_path $HOME/.local/bin"}},
		{"zsh", "/bin/zsh", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc`, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"bash", "/bin/bash", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ` + bashRC, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"sh", "/bin/sh", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"unset", "", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runInstall(t, fakeHome, defaultDir, tc.shell, "")
			for _, want := range tc.wants {
				if !strings.Contains(out, want) {
					t.Errorf("SHELL=%q output lacks %q:\n%s", tc.shell, want, out)
				}
			}
		})
	}

	// Already on PATH: prints no PATH hint.
	t.Run("already-on-path", func(t *testing.T) {
		onPathDir := filepath.Join(work, "onpath")
		out := runInstall(t, fakeHome, onPathDir, "/bin/zsh", onPathDir)
		if strings.Contains(out, "to your PATH") {
			t.Errorf("printed PATH hint even though INSTALL_DIR is on PATH:\n%s", out)
		}
	})

	// Directory with spaces is safely quoted.
	t.Run("dir-with-spaces", func(t *testing.T) {
		spaceDir := filepath.Join(work, "my tools")
		out := runInstall(t, fakeHome, spaceDir, "/usr/bin/fish", "")
		if !strings.Contains(out, "fish_add_path '"+spaceDir+"'") {
			t.Errorf("fish spaced dir output:\n%s", out)
		}
		outBash := runInstall(t, fakeHome, spaceDir, "/bin/zsh", "")
		if !strings.Contains(outBash, `export PATH="`+spaceDir+`:$PATH"`) {
			t.Errorf("zsh spaced dir output:\n%s", outBash)
		}
	})
}
