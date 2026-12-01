package image

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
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

func TestReviewRulesEmbedded(t *testing.T) {
	rules, err := ReviewRules()
	if err != nil {
		t.Fatalf("ReviewRules: %v", err)
	}
	if len(rules) < 8 {
		t.Fatalf("expected at least 8 embedded review rules, got %d", len(rules))
	}
	for _, r := range rules {
		if r.ID == "" || r.Category == "" || r.Reason == "" {
			t.Errorf("rule missing required fields: %+v", r)
		}
		if !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("rule %q must cite an https:// source URL, got %q", r.ID, r.Source)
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

func TestMatchReviewChanges(t *testing.T) {
	changes := []string{
		"/etc/myapp.conf",
		"/etc/profile",
		"/etc/profile.d/tools.sh",
		"/etc/bash.bashrc",
		"/etc/zsh/zshenv",
		"/home/agent/.bashrc",
		"/root/.zprofile",
		"/etc/gitconfig",
		"/home/agent/.gitconfig",
		"/usr/share/git-core/templates/hooks/post-checkout",
		"/usr/local/bin/mytool",
		"/home/agent/.local/bin/helper",
		"/opt/custom/bin/runner",
		"/etc/systemd/system/backdoor.service",
		"/etc/cron.d/nightly",
		"/etc/ld.so.preload",
		"/etc/ld.so.conf.d/extra.conf",
		"/usr/local/libexec/suid-helper",
	}
	setuid := map[string]bool{
		"/usr/local/libexec/suid-helper": true,
		"/usr/bin/passwd":                true, // unchanged base-image setuid must not be flagged
	}
	flagged, err := MatchReviewChanges(changes, setuid, "/home/agent", []string{"/opt/custom/bin"})
	if err != nil {
		t.Fatalf("MatchReviewChanges: %v", err)
	}
	gotByPath := map[string]string{}
	for _, f := range flagged {
		gotByPath[f.Path] = f.Category
	}
	if _, ok := gotByPath["/etc/myapp.conf"]; ok {
		t.Errorf("benign /etc/myapp.conf should not be flagged")
	}
	if _, ok := gotByPath["/usr/bin/passwd"]; ok {
		t.Errorf("unchanged base-image setuid /usr/bin/passwd should not be flagged")
	}
	want := map[string]string{
		"/etc/profile":            "shell",
		"/etc/profile.d/tools.sh": "shell",
		"/etc/bash.bashrc":        "shell",
		"/etc/zsh/zshenv":         "shell",
		"/home/agent/.bashrc":     "shell",
		"/root/.zprofile":         "shell",
		"/etc/gitconfig":          "git",
		"/home/agent/.gitconfig":  "git",
		"/usr/share/git-core/templates/hooks/post-checkout": "git",
		"/usr/local/bin/mytool":                             "path",
		"/home/agent/.local/bin/helper":                     "path",
		"/opt/custom/bin/runner":                            "path",
		"/etc/systemd/system/backdoor.service":              "systemd",
		"/etc/cron.d/nightly":                               "cron",
		"/etc/ld.so.preload":                                "loader",
		"/etc/ld.so.conf.d/extra.conf":                      "loader",
		"/usr/local/libexec/suid-helper":                    "setuid",
	}
	for p, wantCat := range want {
		if gotCat, ok := gotByPath[p]; !ok || gotCat != wantCat {
			t.Errorf("flagged[%q] = %q (ok=%v), want %q", p, gotCat, ok, wantCat)
		}
	}
}

func TestSecretScannerRawAndThreeBase64Alignments(t *testing.T) {
	secretVal := "sk-ant-api03-supersecretvalue987654321"
	sentinelVal := "snt_opaque_gateway_sentinel_42"
	decoyVal := "decoy-token-do-not-save-9999"

	scanner := NewSecretScanner(
		map[string]string{"ANTHROPIC_API_KEY": secretVal},
		map[string]string{"gateway_sentinel": sentinelVal},
		map[string]string{"decoy_aws": decoyVal},
	)
	defer scanner.Clear()

	// Clean content passes.
	var dst bytes.Buffer
	if _, err := scanner.CopyAndScan("/etc/clean.txt", &dst, strings.NewReader("hello world nothing sensitive"), 29); err != nil {
		t.Fatalf("clean scan failed: %v", err)
	}

	// Build payloads for raw + all 3 base64 byte alignments (prefix len 0, 1, 2) + chunk boundary split.
	cases := []struct {
		name     string
		wantName string
		rawVal   string
		payload  []byte
	}{
		{
			name:     "raw_secret",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte("config: " + secretVal + "\n"),
		},
		{
			name:     "base64_align_0",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("AAA" + secretVal + "ZZZ"))),
		},
		{
			name:     "base64_align_1",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("A" + secretVal + "ZZZ"))),
		},
		{
			name:     "base64_align_2",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("AA" + secretVal + "ZZZ"))),
		},
		{
			name:     "chunk_boundary_split",
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   secretVal,
			payload:  append(append(bytes.Repeat([]byte("x"), 65530), []byte(secretVal)...), []byte("tail")...),
		},
		{
			name:     "sentinel_align_1",
			wantName: "gateway_sentinel",
			rawVal:   sentinelVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("!" + sentinelVal + "!"))),
		},
		{
			name:     "decoy_align_2",
			wantName: "decoy_aws",
			rawVal:   decoyVal,
			payload:  []byte(base64.StdEncoding.EncodeToString([]byte("!!" + decoyVal + "!!"))),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := scanner.CopyAndScan("/etc/app/config.json", &out, bytes.NewReader(tc.payload), int64(len(tc.payload)))
			if err == nil {
				t.Fatalf("expected image_secret error for %s, got nil", tc.name)
			}
			ie, ok := AsError(err)
			if !ok || ie.Code != CodeSecret {
				t.Fatalf("expected image.Error{Code:%s}, got %T: %v", CodeSecret, err, err)
			}
			if !strings.Contains(ie.Message, "/etc/app/config.json") || !strings.Contains(ie.Message, tc.wantName) {
				t.Errorf("error message %q must name file path and secret name %q", ie.Message, tc.wantName)
			}
			if strings.Contains(ie.Message, tc.rawVal) || strings.Contains(ie.Hint, tc.rawVal) {
				t.Errorf("error leaked raw secret value in %q / %q", ie.Message, ie.Hint)
			}
		})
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

func TestPinSavedLockfile(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "images.lock")
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	r1 := strings.Repeat("1", 64)
	r2 := strings.Repeat("2", 64)

	entry, err := PinSaved(lockPath, "devtools", d1, "box-a", LockPlatform{
		Arch:       "amd64",
		Digest:     d1,
		RootHash:   r1,
		DataBlocks: 128,
		RootFrom:   "box-a",
	}, false)
	if err != nil {
		t.Fatalf("PinSaved first: %v", err)
	}
	if entry.HostID != "box-a" || entry.Digest != d1 || len(entry.Platforms) != 1 || entry.Platforms[0].RootHash != r1 {
		t.Fatalf("unexpected lock entry: %+v", entry)
	}

	// Same host without replace fails with image_exists.
	if err := CheckSavedRefAvailable(lockPath, "devtools", "box-a", false); err == nil {
		t.Fatal("expected image_exists on same host without replace")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeExists {
		t.Fatalf("expected CodeExists, got %v", err)
	}

	// Another host fails with image_elsewhere even with replace=true.
	if err := CheckSavedRefAvailable(lockPath, "devtools", "box-b", true); err == nil {
		t.Fatal("expected image_elsewhere on second host")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeElsewhere {
		t.Fatalf("expected CodeElsewhere, got %v", err)
	}

	// Same host with replace=true updates digest and root hash.
	entry2, err := PinSaved(lockPath, "devtools", d2, "box-a", LockPlatform{
		Arch:       "amd64",
		Digest:     d2,
		RootHash:   r2,
		DataBlocks: 256,
		RootFrom:   "box-a",
	}, true)
	if err != nil {
		t.Fatalf("PinSaved replace: %v", err)
	}
	if entry2.Digest != d2 || entry2.Platforms[0].RootHash != r2 {
		t.Fatalf("replace did not update entry: %+v", entry2)
	}
}

func TestUnpinSavedLockfile(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "images.lock")
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	d3 := "sha256:" + strings.Repeat("c", 64)
	r1 := strings.Repeat("1", 64)

	// Missing images.lock returns nil without creating the file.
	dropped, err := UnpinSaved(lockPath, "box-a", d1)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("UnpinSaved(missing file) = (%v, %v), want (nil, nil)", dropped, err)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("UnpinSaved created images.lock on empty miss: err=%v", statErr)
	}

	// Pin a pulled OCI image (no host_id), two saved images on box-a pointing to d1,
	// one saved image on box-a pointing to d2, and one saved image on box-b pointing to d1.
	if _, _, _, err := Pin(lockPath, "ghcr.io/acme/dev:1", d1, "box-a", false); err != nil {
		t.Fatalf("Pin OCI: %v", err)
	}
	for _, tc := range []struct {
		ref, digest, host string
	}{
		{"zeta", d1, "box-a"},
		{"alpha", d1, "box-a"},
		{"newer", d2, "box-a"},
		{"other-host", d1, "box-b"},
	} {
		if _, err := PinSaved(lockPath, tc.ref, tc.digest, tc.host, LockPlatform{
			Arch: "amd64", Digest: tc.digest, RootHash: r1, DataBlocks: 64, RootFrom: tc.host,
		}, false); err != nil {
			t.Fatalf("PinSaved(%s): %v", tc.ref, err)
		}
	}

	// Removing d3 (not pinned) leaves everything untouched.
	dropped, err = UnpinSaved(lockPath, "box-a", d3)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("UnpinSaved(unmatched digest) = (%v, %v), want empty", dropped, err)
	}

	// Removing d1 on box-a drops only alpha and zeta (sorted), keeping OCI pin,
	// newer (different digest on box-a) and other-host (same digest on box-b).
	dropped, err = UnpinSaved(lockPath, "box-a", d1)
	if err != nil {
		t.Fatalf("UnpinSaved(box-a, d1): %v", err)
	}
	if strings.Join(dropped, ",") != "alpha,zeta" {
		t.Fatalf("dropped = %v, want [alpha zeta]", dropped)
	}

	lf, err := LoadLock(lockPath)
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	for _, gone := range []string{"alpha", "zeta"} {
		if _, ok := lf.Find(gone); ok {
			t.Errorf("expected %q to be removed from images.lock", gone)
		}
	}
	for _, kept := range []string{"ghcr.io/acme/dev:1", "newer", "other-host"} {
		if _, ok := lf.Find(kept); !ok {
			t.Errorf("expected %q to stay in images.lock", kept)
		}
	}

	// Removing d1 on box-b now drops only other-host, still leaving the OCI pin.
	dropped, err = UnpinSaved(lockPath, "box-b", d1)
	if err != nil || strings.Join(dropped, ",") != "other-host" {
		t.Fatalf("UnpinSaved(box-b, d1) = (%v, %v), want [other-host]", dropped, err)
	}
	lf, err = LoadLock(lockPath)
	if err != nil {
		t.Fatalf("LoadLock after box-b: %v", err)
	}
	if _, ok := lf.Find("ghcr.io/acme/dev:1"); !ok {
		t.Errorf("pulled OCI pin was unexpectedly removed")
	}
	if _, ok := lf.Find("other-host"); ok {
		t.Errorf("other-host pin was not removed")
	}
}

func TestSecretScannerReusesBufferAcrossFiles(t *testing.T) {
	secret := "sk-reuse-secret-99887766"
	sc := NewSecretScanner(map[string]string{"API_KEY": secret})
	defer sc.Clear()

	clean := strings.Repeat("safe-content-line\n", 4096)
	var out1 bytes.Buffer
	if _, err := sc.CopyAndScan("/etc/a.txt", &out1, strings.NewReader(clean), int64(len(clean))); err != nil {
		t.Fatalf("first clean scan failed: %v", err)
	}
	if len(sc.scanBuf) == 0 {
		t.Fatalf("expected reusable scanBuf to be allocated")
	}
	firstPtr := &sc.scanBuf[0]
	for i, b := range sc.scanBuf {
		if b != 0 {
			t.Fatalf("scanBuf[%d] = %d after CopyAndScan returned; expected zeroed buffer", i, b)
		}
	}

	var out2 bytes.Buffer
	if _, err := sc.CopyAndScan("/etc/b.txt", &out2, strings.NewReader(clean), int64(len(clean))); err != nil {
		t.Fatalf("second clean scan failed: %v", err)
	}
	if &sc.scanBuf[0] != firstPtr {
		t.Fatalf("expected scanBuf to be reused across files without reallocating")
	}

	// Secret spanning the 64 KiB chunk boundary must still be caught on the reused buffer.
	boundary := strings.Repeat("A", scanChunkSize-5) + secret + "tail"
	var out3 bytes.Buffer
	_, err := sc.CopyAndScan("/etc/leaked.txt", &out3, strings.NewReader(boundary), int64(len(boundary)))
	ie, ok := AsError(err)
	if !ok || ie.Code != CodeSecret {
		t.Fatalf("expected image_secret across chunk boundary, got %v", err)
	}
	for i, b := range sc.scanBuf {
		if b != 0 {
			t.Fatalf("scanBuf[%d] = %d after secret match; expected zeroed buffer", i, b)
		}
	}
}
