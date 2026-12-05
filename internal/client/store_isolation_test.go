package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

func TestStoreIsolationForEventsFixesForwardsFoldersAndGrants(t *testing.T) {
	globalHome := filepath.Join(t.TempDir(), "global-home")
	globalCfg := filepath.Join(t.TempDir(), "global-cfg")
	globalCache := filepath.Join(t.TempDir(), "global-cache")
	globalState := filepath.Join(t.TempDir(), "global-state")
	t.Setenv("HOME", globalHome)
	t.Setenv("USERPROFILE", globalHome)
	t.Setenv("XDG_CONFIG_HOME", globalCfg)
	t.Setenv("XDG_CACHE_HOME", globalCache)
	t.Setenv("XDG_STATE_HOME", globalState)

	stHome := filepath.Join(t.TempDir(), "st-home")
	st := NewStore(Roots{
		HomeDir:   stHome,
		ConfigDir: filepath.Join(t.TempDir(), "st-cfg"),
		CacheDir:  filepath.Join(t.TempDir(), "st-cache"),
		StateDir:  filepath.Join(t.TempDir(), "st-state"),
	})
	ctx := WithStore(context.Background(), st)

	// 1. Conn.FinishSession uses c.storeFor(ctx).ForgetCopyIn instead of DefaultStore.
	if err := DefaultStore().RememberCopyIn("box", "s1", []string{"/tmp/global.txt"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberCopyIn("box", "s1", []string{"/tmp/custom.txt"}); err != nil {
		t.Fatal(err)
	}
	conn := dialStubBridgeConn(t, "box", []string{api.FeatureEvents}, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpSessionFinish:
			return api.SessionFinishResult{Action: "removed"}, nil
		case api.OpPrune:
			return api.PruneResult{Sessions: []api.PruneSession{
				{ID: "p-rm", Action: "removed"},
				{ID: "p-keep", Action: "kept"},
			}}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op"}
	})
	conn.Store = st
	if _, err := conn.FinishSession(ctx, "s1"); err != nil {
		t.Fatalf("FinishSession: %v", err)
	}
	if got, err := st.SavedCopyIn("box", "s1"); err != nil || len(got) != 0 {
		t.Fatalf("explicit store copy-in not forgotten: (%v, %v)", got, err)
	}
	if got, err := DefaultStore().SavedCopyIn("box", "s1"); err != nil || len(got) != 1 || got[0] != "/tmp/global.txt" {
		t.Fatalf("DefaultStore copy-in was clobbered by explicit store FinishSession: (%v, %v)", got, err)
	}

	// 1b. Conn.Prune forgets copy-in records for removed sessions only when !DryRun.
	if err := DefaultStore().RememberCopyIn("box", "p-rm", []string{"/tmp/global-rm.txt"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberCopyIn("box", "p-rm", []string{"/tmp/custom-rm.txt"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberCopyIn("box", "p-keep", []string{"/tmp/custom-keep.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Prune(ctx, api.PruneArgs{DryRun: true}); err != nil {
		t.Fatalf("Prune(dry-run): %v", err)
	}
	if got, err := st.SavedCopyIn("box", "p-rm"); err != nil || len(got) != 1 {
		t.Fatalf("Prune(dry-run) forgot copy-in prematurely: (%v, %v)", got, err)
	}
	if _, err := conn.Prune(ctx, api.PruneArgs{}); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if got, err := st.SavedCopyIn("box", "p-rm"); err != nil || len(got) != 0 {
		t.Fatalf("Prune did not forget removed session copy-in: (%v, %v)", got, err)
	}
	if got, err := st.SavedCopyIn("box", "p-keep"); err != nil || len(got) != 1 {
		t.Fatalf("Prune forgot kept session copy-in: (%v, %v)", got, err)
	}
	if got, err := DefaultStore().SavedCopyIn("box", "p-rm"); err != nil || len(got) != 1 {
		t.Fatalf("DefaultStore copy-in was clobbered by explicit store Prune: (%v, %v)", got, err)
	}

	// 2. ApplyLocalFixes operates on storeFromContext(ctx), leaving global ConfigDir untouched.
	if err := os.MkdirAll(filepath.Join(DefaultStore().ConfigDir(), "ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	globalOrphan := filepath.Join(DefaultStore().ConfigDir(), "ssh", "config-ghost")
	if err := os.WriteFile(globalOrphan, []byte("Host ghost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(st.ConfigDir(), "ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	customOrphan := filepath.Join(st.ConfigDir(), "ssh", "config-stale")
	if err := os.WriteFile(customOrphan, []byte("Host stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixes, err := ApplyLocalFixes(ctx, []string{"ssh-configs"})
	if err != nil {
		t.Fatalf("ApplyLocalFixes: %v", err)
	}
	if len(fixes) != 1 || !fixes[0].Done {
		t.Fatalf("ApplyLocalFixes = %+v, want 1 completed ssh-configs fix", fixes)
	}
	if _, err := os.Stat(customOrphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("custom store orphan not removed: %v", err)
	}
	if _, err := os.Stat(globalOrphan); err != nil {
		t.Fatalf("global store orphan was deleted by isolated ApplyLocalFixes: %v", err)
	}

	// 3. (*Store).RegisterActiveForward / LookupActiveForward stay isolated from DefaultStore.
	release := st.RegisterActiveForward("box", "s1", 3000, 41234)
	defer release()
	if rec, ok := st.LookupActiveForward("box", "s1", 3000); !ok || rec.LocalPort != 41234 {
		t.Fatalf("st.LookupActiveForward = (%+v, %v), want port 41234", rec, ok)
	}
	if _, ok := DefaultStore().LookupActiveForward("box", "s1", 3000); ok {
		t.Fatal("explicit store forward leaked into DefaultStore")
	}

	// 4. (*Store) folder-session methods stay isolated from DefaultStore.
	proj := t.TempDir()
	if err := st.RememberFolderSession(FolderSession{Folder: proj, Agent: "claude", Host: "box", SessionID: "s1"}); err != nil {
		t.Fatalf("st.RememberFolderSession: %v", err)
	}
	if rec, ok, err := st.LookupFolderSession(proj, "claude", "box"); err != nil || !ok || rec.SessionID != "s1" {
		t.Fatalf("st.LookupFolderSession = (%+v, %v, %v), want s1", rec, ok, err)
	}
	if rec, host, ok, err := st.LookupFolderSessionAnyHost(proj, "claude", []Host{{Name: "box"}}); err != nil || !ok || rec.SessionID != "s1" || host.Name != "box" {
		t.Fatalf("st.LookupFolderSessionAnyHost = (%+v, %+v, %v, %v), want s1/box", rec, host, ok, err)
	}
	if _, ok, err := DefaultStore().LookupFolderSession(proj, "claude", "box"); err != nil || ok {
		t.Fatalf("explicit store folder session leaked into DefaultStore: ok=%v err=%v", ok, err)
	}
	if err := st.ForgetFolderSession(proj, "claude", "box"); err != nil {
		t.Fatalf("st.ForgetFolderSession: %v", err)
	}
	if _, ok, err := st.LookupFolderSession(proj, "claude", "box"); err != nil || ok {
		t.Fatalf("st.ForgetFolderSession did not remove entry: ok=%v err=%v", ok, err)
	}

	// 5. CheckSecretsDefined is pure (no global settingsPath); (*Store).CheckSecretsDefined names st.SettingsPath().
	var ue *UserError
	err = CheckSecretsDefined(Settings{}, []string{"MISSING"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_found" {
		t.Fatalf("CheckSecretsDefined = %v, want secret_not_found", err)
	}
	if strings.Contains(ue.Hint, globalCfg) || !strings.Contains(ue.Hint, "in config.toml.") {
		t.Fatalf("CheckSecretsDefined hint = %q, want generic config.toml without global path", ue.Hint)
	}
	err = st.CheckSecretsDefined(Settings{}, []string{"MISSING"})
	if !errors.As(err, &ue) || !strings.Contains(ue.Hint, st.SettingsPath()) {
		t.Fatalf("st.CheckSecretsDefined hint = %q, want %q", ue.Hint, st.SettingsPath())
	}
	if !AlertURLHasCredential("https://example.com/hook?api_key=abc") || !clickURLHasCredential("https://example.com/open?signature=abc") {
		t.Fatal("queryHasCredential failed to detect credential query keys")
	}

	// 6. ImagePolicySettings.ToSupplyIn and image verification expand "~/" via the contextual Store.
	_, rawRoot, err := sigstore.LoadTrustedRoot("")
	if err != nil {
		t.Fatalf("LoadTrustedRoot embedded: %v", err)
	}
	if err := os.MkdirAll(stHome, 0o700); err != nil {
		t.Fatal(err)
	}
	wantRoot := filepath.Join(stHome, "trusted_root.json")
	if err := os.WriteFile(wantRoot, rawRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	imgSettings := DefaultSettings()
	imgSettings.Sandbox.ImagePolicy = ImagePolicySettings{
		Identity:    "builder@example.com",
		Issuer:      "https://token.actions.githubusercontent.com",
		TrustedRoot: "~/trusted_root.json",
	}
	if got := imgSettings.Sandbox.ImagePolicy.ToSupplyIn(st).TrustedRoot; got != wantRoot {
		t.Fatalf("ToSupplyIn(st).TrustedRoot = %q, want %q", got, wantRoot)
	}
	if got := imgSettings.Sandbox.ImagePolicy.ToSupply().TrustedRoot; got != filepath.Join(globalHome, "trusted_root.json") {
		t.Fatalf("ToSupply().TrustedRoot = %q, want %q", got, filepath.Join(globalHome, "trusted_root.json"))
	}

	origResolve, origVerify := imageResolveFunc, imageVerifyFunc
	t.Cleanup(func() { imageResolveFunc, imageVerifyFunc = origResolve, origVerify })
	const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	imageResolveFunc = func(_ context.Context, ref string) (*image.Resolved, error) {
		return &image.Resolved{Ref: ref, Digest: testDigest, ManifestChecked: true}, nil
	}
	var verifiedRoots []string
	imageVerifyFunc = func(_ context.Context, _, _, _ string, _ map[string]string, policy sigstore.ImagePolicy) (image.LockSignature, error) {
		verifiedRoots = append(verifiedRoots, policy.TrustedRoot)
		h, herr := policy.Hash()
		if herr != nil {
			return image.LockSignature{}, herr
		}
		return image.LockSignature{
			Arch:           "amd64",
			PlatformDigest: testDigest,
			SignedBy:       policy.Identity,
			Policy:         h,
		}, nil
	}
	if _, err := ResolveAndPinImageForHost(ctx, imgSettings, "ghcr.io/acme/dev:v1", "box", "amd64", false); err != nil {
		t.Fatalf("ResolveAndPinImageForHost with isolated Store: %v", err)
	}
	if _, err := EnsurePinnedImageForStart(ctx, imgSettings, "ghcr.io/acme/start:v1", "box", "amd64"); err != nil {
		t.Fatalf("EnsurePinnedImageForStart with isolated Store: %v", err)
	}
	if len(verifiedRoots) != 2 || verifiedRoots[0] != wantRoot || verifiedRoots[1] != wantRoot {
		t.Fatalf("verifiedRoots = %q, want [%q %q]", verifiedRoots, wantRoot, wantRoot)
	}
}
