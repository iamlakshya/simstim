package image

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestValidateSaveRef(t *testing.T) {
	valid := []string{"a", "devtools", "dev.tools_1-x", strings.Repeat("a", 64)}
	for _, ref := range valid {
		if err := ValidateSaveRef(ref); err != nil {
			t.Errorf("ValidateSaveRef(%q) unexpected error: %v", ref, err)
		}
	}
	invalid := []string{"", "default", "DevTools", "-bad", ".bad", "_bad", "a/b", "a:b", "a@b", "a b", strings.Repeat("a", 65)}
	for _, ref := range invalid {
		if err := ValidateSaveRef(ref); err == nil {
			t.Errorf("ValidateSaveRef(%q) expected error, got nil", ref)
		}
	}
}

func TestSaveExcludePaths(t *testing.T) {
	cfg := SaveExcludeConfig{
		GuestHome:      "/home/dev",
		WorkspaceGuest: "/home/dev/repo",
		StateDirs:      []string{".myagent"},
		CacheDirs:      []string{".cache/custom"},
		DecoyPaths:     []string{"/etc/decoy-token.conf", "/home/dev/decoy.txt"},
	}

	mustExclude := []string{
		"/proc",
		"/proc/1/environ",
		"/sys/kernel/notes",
		"/dev/null",
		"/work",
		"/work/app/main.go",
		"/home/dev/repo",
		"/home/dev/repo/README.md",
		"/mnt/data",
		"/tmp/scratch",
		"/var/tmp/build",
		"/run/" + brand.Name + "/sock",
		"/opt/agents/bin/claude",
		"/opt/" + brand.Name + "/helper",
		"/home/dev/.myagent/history",
		"/home/dev/.claude/projects/abc.jsonl",
		"/home/agent/.codex/sessions/2026/a.jsonl",
		"/home/dev/.cache/custom/pkg.tgz",
		"/etc/decoy-token.conf",
		"/home/dev/decoy.txt",
		// Paste-guard refused folders & files in guestHome and /root.
		"/home/dev/.ssh/id_ed25519",
		"/home/dev/.aws/credentials",
		"/home/dev/.config/gh/hosts.yml",
		"/home/dev/.gnupg/secring.gpg",
		"/home/dev/.kube/config",
		"/home/dev/.docker/config.json",
		"/home/dev/Library/Keychains/login.keychain-db",
		"/home/dev/.env",
		"/home/dev/.ENV.local",
		"/home/dev/certs/server.PEM",
		"/home/dev/private.key",
		"/home/dev/id_rsa",
		"/home/dev/CREDENTIALS.json",
		"/root/.ssh/authorized_keys",
		"/root/.env.production",
		"/root/client.key",
	}
	// Every default cache path from caches.toml must be excluded.
	defaultCaches, err := sandbox.DefaultCachePaths()
	if err != nil {
		t.Fatalf("DefaultCachePaths: %v", err)
	}
	for _, c := range defaultCaches {
		mustExclude = append(mustExclude, "/home/dev/"+c+"/entry")
	}
	// Every LoginFiles path from the agent table (agents.All) must be excluded.
	for _, a := range agents.All() {
		if a.Setup == nil {
			continue
		}
		for _, lf := range a.Setup.LoginFiles {
			rel := strings.TrimPrefix(strings.TrimSpace(lf), "~/")
			if rel != "" {
				mustExclude = append(mustExclude, "/home/dev/"+rel, "/root/"+rel)
			}
		}
	}
	for _, p := range mustExclude {
		if why, drop := ShouldExcludeSavePath(p, cfg); !drop || why == "" {
			t.Errorf("ShouldExcludeSavePath(%q) = (%q, %v), want excluded with reason", p, why, drop)
		}
	}

	mustKeep := []string{
		"/etc/myapp.conf",
		"/usr/local/bin/mytool",
		"/usr/share/doc/readme",
		"/home/dev",
		"/home/dev/.bashrc",
		"/home/dev/.local/bin/tool",
		"/home/dev/.env.example",
		"/home/dev/.env.sample",
		"/home/dev/.env.template",
		"/var/lib/dpkg/status",
	}
	for _, p := range mustKeep {
		if why, drop := ShouldExcludeSavePath(p, cfg); drop {
			t.Errorf("ShouldExcludeSavePath(%q) = (%q, true), want kept", p, why)
		}
	}
}

func makeSaveTestTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			if e.typeflag == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
			Format:   tar.FormatPAX,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", e.name, err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatalf("write tar body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
}

func TestStageSaveFromTarKeepDropAndPrune(t *testing.T) {
	storeDir := t.TempDir()
	t.Cleanup(func() { _ = RemoveTree(storeDir) })
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	store := NewStore(storeDir)
	store.Now = func() time.Time { return now }

	// Rogue guest sends excluded LoginFiles, decoy, private .ssh, /work, /tmp alongside real tools.
	rawTar := makeSaveTestTar(t, []tarEntry{
		{name: "etc", typeflag: tar.TypeDir},
		{name: "etc/myapp.conf", body: "enabled=1\n"},
		{name: "etc/decoy.key", body: "decoy-file-body"},
		{name: "usr", typeflag: tar.TypeDir},
		{name: "usr/local", typeflag: tar.TypeDir},
		{name: "usr/local/bin", typeflag: tar.TypeDir},
		{name: "usr/local/bin/mytool", mode: 0o755, body: "#!/bin/sh\necho hi\n"},
		{name: "usr/local/libexec", typeflag: tar.TypeDir},
		{name: "usr/local/libexec/suidtool", mode: 0o4755, body: "binary"},
		{name: "work", typeflag: tar.TypeDir},
		{name: "work/repo.txt", body: "workspace"},
		{name: "tmp", typeflag: tar.TypeDir},
		{name: "tmp/scratch", body: "tmp"},
		{name: "home", typeflag: tar.TypeDir},
		{name: "home/agent", typeflag: tar.TypeDir, mode: 0o700},
		{name: "home/agent/.codex", typeflag: tar.TypeDir, mode: 0o700},
		{name: "home/agent/.codex/auth.json", mode: 0o600, body: `{"tokens":{"access_token":"live"}}`},
		{name: "home/agent/.ssh", typeflag: tar.TypeDir, mode: 0o700},
		{name: "home/agent/.ssh/id_ed25519", mode: 0o600, body: "private key"},
	})

	saveID := NewSaveID()
	stageDir, err := store.IncomingDir(saveID)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := StageSaveFromTar(bytes.NewReader(rawTar), stageDir, saveID, SaveStageConfig{
		Ref:        "devtools",
		Arch:       runtime.GOARCH,
		Changes:    []string{"/etc/myapp.conf", "/usr/local/bin/mytool", "/usr/local/libexec/suidtool"},
		GuestHome:  "/home/agent",
		DecoyPaths: []string{"/etc/decoy.key"},
	})
	if err != nil {
		t.Fatalf("StageSaveFromTar: %v", err)
	}
	if meta.Ref != "devtools" || meta.Digest == "" || meta.RootHash == "" || meta.Size <= 0 {
		t.Fatalf("unexpected SaveMeta: %+v", meta)
	}
	if len(meta.Skipped) == 0 {
		t.Fatalf("expected rogue excluded paths to be recorded in Skipped")
	}
	// Flagged must include both /usr/local/bin/mytool (path) and /usr/local/libexec/suidtool (setuid).
	flaggedPaths := map[string]string{}
	for _, f := range meta.Flagged {
		flaggedPaths[f.Path] = f.Category
	}
	if flaggedPaths["/usr/local/bin/mytool"] != "path" {
		t.Errorf("missing path flag for /usr/local/bin/mytool: %+v", meta.Flagged)
	}
	if flaggedPaths["/usr/local/libexec/suidtool"] != "setuid" {
		t.Errorf("missing setuid flag for /usr/local/libexec/suidtool: %+v", meta.Flagged)
	}

	// KeepSaved promotes into store and cleans up incoming/<saveID>.
	rec, keptMeta, err := store.KeepSaved(saveID)
	if err != nil {
		t.Fatalf("KeepSaved: %v", err)
	}
	if !rec.Saved || rec.Ref != "devtools" || rec.Digest != meta.Digest || keptMeta.SaveID != saveID {
		t.Fatalf("unexpected kept record: rec=%+v meta=%+v", rec, keptMeta)
	}
	if _, err := os.Stat(stageDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stageDir should be removed after KeepSaved, stat err=%v", err)
	}

	// Verify none of the excluded paths made it into extracted rootfs/.
	hexDigest, err := ParseSHA256(rec.PlatformDigest)
	if err != nil {
		t.Fatal(err)
	}
	rf := store.RootfsPath(hexDigest)
	for _, kept := range []string{"etc/myapp.conf", "usr/local/bin/mytool"} {
		if _, err := os.Stat(filepath.Join(rf, kept)); err != nil {
			t.Errorf("expected %s in saved rootfs: %v", kept, err)
		}
	}
	for _, gone := range []string{"work/repo.txt", "tmp/scratch", "etc/decoy.key", "home/agent/.codex/auth.json", "home/agent/.ssh/id_ed25519"} {
		if _, err := os.Lstat(filepath.Join(rf, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("excluded path %s leaked into saved rootfs! err=%v", gone, err)
		}
	}

	// FindByRef resolves saved image by name.
	found, _, err := store.FindByRef("devtools", runtime.GOARCH)
	if err != nil || found.Digest != rec.Digest {
		t.Fatalf("FindByRef(devtools) = (%+v, %v), want %s", found, err, rec.Digest)
	}

	// Secret value in tar fails with image_secret and leaves nothing in incoming/.
	secretTar := makeSaveTestTar(t, []tarEntry{
		{name: "etc", typeflag: tar.TypeDir},
		{name: "etc/leak.txt", body: "token=sk-secret-value-123456"},
	})
	badID := NewSaveID()
	badStage, _ := store.IncomingDir(badID)
	_, err = StageSaveFromTar(bytes.NewReader(secretTar), badStage, badID, SaveStageConfig{
		Ref:     "leaked",
		Secrets: map[string]string{"API_KEY": "sk-secret-value-123456"},
	})
	if ie, ok := AsError(err); !ok || ie.Code != CodeSecret {
		t.Fatalf("expected image_secret, got %v", err)
	}
	if _, statErr := os.Stat(badStage); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("stageDir must be deleted on image_secret, stat err=%v", statErr)
	}

	// DropSaved removes an unkept save; Prune removes incoming saves older than 1 hour.
	dropID := NewSaveID()
	dropStage, _ := store.IncomingDir(dropID)
	if _, err := StageSaveFromTar(bytes.NewReader(rawTar), dropStage, dropID, SaveStageConfig{Ref: "dropped", SkipRootfs: true}); err != nil {
		t.Fatalf("stage for drop: %v", err)
	}
	if err := store.DropSaved(dropID); err != nil {
		t.Fatalf("DropSaved: %v", err)
	}
	if _, statErr := os.Stat(dropStage); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("DropSaved left %s behind", dropStage)
	}

	oldID := NewSaveID()
	oldStage, _ := store.IncomingDir(oldID)
	if _, err := StageSaveFromTar(bytes.NewReader(rawTar), oldStage, oldID, SaveStageConfig{Ref: "stale", SkipRootfs: true}); err != nil {
		t.Fatalf("stage old: %v", err)
	}
	oldTime := now.Add(-2 * time.Hour)
	_ = os.Chtimes(oldStage, oldTime, oldTime)

	freshID := NewSaveID()
	freshStage, _ := store.IncomingDir(freshID)
	if _, err := StageSaveFromTar(bytes.NewReader(rawTar), freshStage, freshID, SaveStageConfig{Ref: "fresh", SkipRootfs: true}); err != nil {
		t.Fatalf("stage fresh: %v", err)
	}
	freshTime := now.Add(-10 * time.Minute)
	_ = os.Chtimes(freshStage, freshTime, freshTime)

	if _, err := store.Prune(PruneKeep{SessionImages: []string{rec.Digest}}); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if _, err := os.Stat(oldStage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected stale incoming save (>1h) to be pruned")
	}
	if _, err := os.Stat(freshStage); err != nil {
		t.Errorf("expected fresh incoming save (<1h) to stay: %v", err)
	}
}
