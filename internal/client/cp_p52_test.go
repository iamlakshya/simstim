package client

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestCheckCPMax(t *testing.T) {
	if got, canon, err := CheckCPMax(""); err != nil || got != DefaultCPMaxBytes || canon != api.DefaultCPMax {
		t.Fatalf("CheckCPMax(\"\") = (%d, %q, %v), want (%d, %q, nil)", got, canon, err, DefaultCPMaxBytes, api.DefaultCPMax)
	}
	if got, _, err := CheckCPMax("1G"); err != nil || got != 1<<30 {
		t.Fatalf("CheckCPMax(\"1G\") = (%d, %v), want (%d, nil)", got, err, int64(1<<30))
	}
	if got, _, err := CheckCPMax("64K"); err != nil || got != 64<<10 {
		t.Fatalf("CheckCPMax(\"64K\") = (%d, %v), want (%d, nil)", got, err, int64(64<<10))
	}
	for _, bad := range []string{"nope", "0M", "-5M", "100"} {
		var ue *UserError
		if _, _, err := CheckCPMax(bad); !errors.As(err, &ue) || ue.Code != "cp_max_invalid" || ue.Kind != KindUsage || ue.Hint == "" {
			t.Fatalf("CheckCPMax(%q) = %v, want UserError{Code:cp_max_invalid, Kind:KindUsage}", bad, err)
		}
	}
	s := DefaultSettings()
	s.Sandbox.CPMax = "bad"
	var ue *UserError
	if err := ValidatePackageSettings(s); !errors.As(err, &ue) || ue.Code != "cp_max_invalid" {
		t.Fatalf("ValidatePackageSettings(bad CPMax) = %v, want cp_max_invalid", err)
	}
}

func TestCPGuestTildeAndAllowedRootsAndSymlinkEscape(t *testing.T) {
	sandbox := t.TempDir()
	workDir := filepath.Join(sandbox, "work", "app")
	homeDir := filepath.Join(sandbox, "home", "agent")
	tmpDir := filepath.Join(sandbox, "tmp")
	mntDir := filepath.Join(sandbox, "mnt")
	etcDir := filepath.Join(sandbox, "etc")
	for _, d := range []string{workDir, homeDir, tmpDir, mntDir, etcDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(homeDir, "notes.md"), []byte("agent-notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "passwd"), []byte("root:x:0:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Planted guest symlink inside /work pointing outside allowed folders to /etc.
	if err := os.Symlink(etcDir, filepath.Join(workDir, "escape")); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, workDir)
	local := t.TempDir()
	walled := CopyOptions{
		RemoteHome: filepath.ToSlash(homeDir),
		AllowedRemoteRoots: []string{
			filepath.ToSlash(filepath.Join(sandbox, "work")),
			filepath.ToSlash(homeDir),
			filepath.ToSlash(tmpDir),
			filepath.ToSlash(mntDir),
		},
	}

	// 1. ~/notes.md expands to the guest home directory on copy-out.
	if _, err := CopyFromSFTP(sc, "~/notes.md", local, walled); err != nil {
		t.Fatalf("CopyFromSFTP(~/notes.md): %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(local, "notes.md")); err != nil || string(b) != "agent-notes\n" {
		t.Fatalf("notes.md = %q (%v)", b, err)
	}

	// 2. ~/upload.md expands to the guest home directory on copy-in.
	up := filepath.Join(local, "upload.md")
	if err := os.WriteFile(up, []byte("from-laptop\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CopyToSFTP(sc, up, "~/upload.md", walled); err != nil {
		t.Fatalf("CopyToSFTP(~/upload.md): %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(homeDir, "upload.md")); err != nil || string(b) != "from-laptop\n" {
		t.Fatalf("home/upload.md = %q (%v)", b, err)
	}

	// 3. ~other/file and ~/ without RemoteHome are refused with cp_path.
	var ue *UserError
	if _, err := CopyFromSFTP(sc, "~other/notes.md", local, walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("~other = %v, want cp_path", err)
	}
	if _, err := CopyFromSFTP(sc, "~/notes.md", local, CopyOptions{}); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("~/ without RemoteHome = %v, want cp_path", err)
	}

	// 4. ".." segments are refused with cp_path in both directions.
	for _, bad := range []string{"../etc/passwd", "a/../b", "~/../etc/passwd"} {
		if _, err := CopyFromSFTP(sc, bad, local, walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
			t.Fatalf("CopyFromSFTP(%q) = %v, want cp_path", bad, err)
		}
		if _, err := CopyToSFTP(sc, up, bad, walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
			t.Fatalf("CopyToSFTP(%q) = %v, want cp_path", bad, err)
		}
	}

	// 5. Paths outside the four allowed folders fail with cp_path in both directions.
	etcPasswd := filepath.ToSlash(filepath.Join(etcDir, "passwd"))
	if _, err := CopyFromSFTP(sc, etcPasswd, local, walled); !errors.As(err, &ue) || ue.Code != "cp_path" || !strings.Contains(ue.Msg, "/work") {
		t.Fatalf("CopyFromSFTP(/etc/passwd) = %v, want cp_path naming allowed folders", err)
	}
	etcTarget := filepath.ToSlash(filepath.Join(etcDir, "pwn.txt"))
	if _, err := CopyToSFTP(sc, up, etcTarget, walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("CopyToSFTP(/etc/pwn.txt) = %v, want cp_path", err)
	}

	// 6. Planted guest symlink inside /work pointing to /etc is blocked both out and in.
	if _, err := CopyFromSFTP(sc, "escape/passwd", local, walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("CopyFromSFTP(escape/passwd) = %v, want cp_path", err)
	}
	if _, err := CopyToSFTP(sc, up, "escape/pwn.txt", walled); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("CopyToSFTP(escape/pwn.txt) = %v, want cp_path", err)
	}
	if _, err := os.Lstat(filepath.Join(etcDir, "pwn.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("CopyToSFTP wrote through guest symlink into /etc!")
	}
	// Copying directly onto the symlink without -f refuses with cp_exists instead of following into /etc.
	if _, err := CopyToSFTP(sc, up, "escape", walled); !errors.As(err, &ue) || ue.Code != "cp_exists" {
		t.Fatalf("CopyToSFTP(escape) = %v, want cp_exists", err)
	}
	if _, err := os.Lstat(filepath.Join(etcDir, "upload.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("CopyToSFTP followed symlink dir into /etc!")
	}

	// 7. Copying into "." when cwd itself is inside a .git folder fails with cp_git.
	gitHooks := filepath.Join(local, "repo", ".git", "hooks")
	if err := os.MkdirAll(gitHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(gitHooks)
	if _, err := CopyFromSFTP(sc, "~/notes.md", ".", walled); !errors.As(err, &ue) || ue.Code != "cp_git" {
		t.Fatalf("CopyFromSFTP into cwd inside .git = %v, want cp_git", err)
	}
}

// lyingSizeHandler serves an SFTP file whose Lstat claims statedSize bytes while
// Fileread streams the larger payload, testing spec 21.1's per-file byte cap.
type lyingSizeHandler struct {
	name       string
	statedSize int64
	payload    []byte
}

func (h *lyingSizeHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if filepath.Base(r.Filepath) != h.name {
		return nil, os.ErrNotExist
	}
	return bytes.NewReader(h.payload), nil
}

func (h *lyingSizeHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "Stat", "Lstat":
		if filepath.Base(r.Filepath) == h.name {
			return listerAt{fakeFileInfo{name: h.name, size: h.statedSize}}, nil
		}
		if r.Filepath == "/" || r.Filepath == "." {
			return listerAt{fakeFileInfo{name: ".", dir: true}}, nil
		}
		return nil, os.ErrNotExist
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[offset:])
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}

type fakeFileInfo struct {
	name string
	size int64
	dir  bool
}

func (f fakeFileInfo) Name() string { return f.name }
func (f fakeFileInfo) Size() int64  { return f.size }
func (f fakeFileInfo) Mode() os.FileMode {
	if f.dir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (f fakeFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

func TestCPFileSendingMoreThanStatedSize(t *testing.T) {
	h := &lyingSizeHandler{
		name:       "lied.bin",
		statedSize: 10,
		payload:    bytes.Repeat([]byte("A"), 200),
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := sftp.NewRequestServer(
		testPipeRWC{r: c2sR, w: s2cW},
		sftp.Handlers{FileGet: h, FileList: h},
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve()
		_ = s2cW.Close()
	}()
	sc, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	t.Cleanup(func() {
		_ = sc.Close()
		_ = c2sW.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})

	local := t.TempDir()
	var ue *UserError
	_, err = CopyFromSFTP(sc, "/lied.bin", local, CopyOptions{MaxBytes: 1024})
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("CopyFromSFTP(lying size) = %v, want cp_too_big", err)
	}
	if !strings.Contains(ue.Msg, "grew past its stated size") || strings.Contains(ue.Msg, "cp copies at most") {
		t.Fatalf("CopyFromSFTP(lying size) msg = %q, want stated-size growth message (not aggregate cap)", ue.Msg)
	}
	entries, rerr := os.ReadDir(local)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover files in destination after lying-size abort: %v", entries)
	}
}

func TestCPConcurrentDestinationAppearsBeforeCommit(t *testing.T) {
	remote := t.TempDir()
	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(remote, "race.txt"), []byte("from-remote\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remote)

	// Without -f, a file appearing after download/staging and before commit stays
	// untouched and returns cp_exists with no leftover temp file.
	origHook := beforeCommitCopyHook
	beforeCommitCopyHook = func(destRel string) {
		_ = os.WriteFile(filepath.Join(local, filepath.FromSlash(destRel)), []byte("preexisting-local\n"), 0o644)
	}
	t.Cleanup(func() { beforeCommitCopyHook = origHook })

	var ue *UserError
	if _, err := CopyFromSFTP(sc, "race.txt", local, CopyOptions{}); !errors.As(err, &ue) || ue.Code != "cp_exists" {
		t.Fatalf("concurrent appear without -f = %v, want cp_exists", err)
	}
	b, err := os.ReadFile(filepath.Join(local, "race.txt"))
	if err != nil || string(b) != "preexisting-local\n" {
		t.Fatalf("preexisting local file changed: %q (%v)", b, err)
	}
	entries, err := os.ReadDir(local)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "race.txt" {
		t.Fatalf("unexpected temp files left behind: %v", entries)
	}

	// With -f, it replaces cleanly.
	beforeCommitCopyHook = nil
	if _, err := CopyFromSFTP(sc, "race.txt", local, CopyOptions{Force: true}); err != nil {
		t.Fatalf("force copy = %v", err)
	}
	b, err = os.ReadFile(filepath.Join(local, "race.txt"))
	if err != nil || string(b) != "from-remote\n" {
		t.Fatalf("force copy result = %q (%v)", b, err)
	}
}
