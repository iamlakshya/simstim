package client

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestEnsureSavedHostPinnedPropagatesCorruptHostsError(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err := os.WriteFile(st.HostsPath(), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := WithStore(t.Context(), st)
	err := ensureSavedHostPinned(ctx, Host{Name: "box", SSH: "dev@box"}, false)
	if err == nil {
		t.Fatal("ensureSavedHostPinned succeeded with corrupt hosts.toml, want error")
	}
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindUsage {
		t.Fatalf("ensureSavedHostPinned err = %T (%v), want *UserError KindUsage", err, err)
	}
}

func TestSaveHostsRefusesCorruptExistingHostsFile(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	corrupt := "default = \"box\"\n[broken\n"
	if err := os.WriteFile(st.HostsPath(), []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	err := st.SaveHosts(t.Context(), []Host{{Name: "box", SSH: "dev@box"}})
	if err == nil {
		t.Fatal("SaveHosts overwrote corrupt hosts.toml, want error")
	}
	got, rerr := os.ReadFile(st.HostsPath())
	if rerr != nil {
		t.Fatalf("read hosts.toml: %v", rerr)
	}
	if string(got) != corrupt {
		t.Fatalf("corrupt hosts.toml was modified:\ngot:  %q\nwant: %q", string(got), corrupt)
	}
}

func TestSaveHostsRefusesPayloadOverMaxConfigBytes(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err := st.SaveHosts(t.Context(), []Host{{Name: "keep", SSH: "dev@keep"}}); err != nil {
		t.Fatalf("initial SaveHosts: %v", err)
	}
	before, err := os.ReadFile(st.HostsPath())
	if err != nil {
		t.Fatal(err)
	}

	hugeHost := Host{
		Name:   "huge",
		SSH:    "dev@huge",
		Labels: map[string]string{"pad": strings.Repeat("x", MaxConfigBytes+1024)},
	}
	err = st.SaveHosts(t.Context(), []Host{hugeHost})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindRefused {
		t.Fatalf("oversized SaveHosts err = %#v, want UserError KindRefused", err)
	}
	after, err := os.ReadFile(st.HostsPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("oversized SaveHosts modified existing hosts.toml")
	}
}

func TestStoreSecretInKeychainPreservesCancel(t *testing.T) {
	for _, goOS := range []string{"darwin", "linux"} {
		t.Run(goOS, func(t *testing.T) {
			withKeychainHooks(t, goOS,
				func(string) (string, error) { return "/usr/bin/fake", nil },
				func(ctx context.Context, _ string, _ []string, _ []byte) (string, error) {
					return "security: cancelled", stoppedBefore("store the secret", context.Canceled)
				},
			)
			_, err := StoreSecretInKeychain(t.Context(), "API_KEY", []byte("secret-value"))
			if err == nil {
				t.Fatal("expected cancellation error")
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want errors.Is(context.Canceled)", err)
			}
			var ue *UserError
			if !errors.As(err, &ue) || ue.Kind != KindCancelled {
				t.Fatalf("err = %T (%v), want *UserError KindCancelled", err, err)
			}
		})
	}
}

func TestStoreAndConfigureSecretSerializesKeychainAndConfig(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	ctx := WithStore(t.Context(), st)

	var (
		mu       sync.Mutex
		inFlight int
		overlap  bool
		lastVal  string
	)
	withKeychainHooks(t, "darwin",
		func(string) (string, error) { return "/usr/bin/security", nil },
		func(_ context.Context, _ string, _ []string, stdin []byte) (string, error) {
			mu.Lock()
			inFlight++
			if inFlight > 1 {
				overlap = true
			}
			mu.Unlock()

			time.Sleep(40 * time.Millisecond)

			mu.Lock()
			lastVal = string(stdin)
			inFlight--
			mu.Unlock()
			return "", nil
		},
	)

	const singleVal = "singleline"
	const multiVal = "line1\nline2"
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = StoreAndConfigureSecret(ctx, "SHARED_TOKEN", []byte(singleVal))
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = StoreAndConfigureSecret(ctx, "SHARED_TOKEN", []byte(multiVal))
	}()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
	}
	if overlap {
		t.Fatal("concurrent StoreAndConfigureSecret calls overlapped inside keychain store")
	}

	s, err := st.LoadSettingsStrict()
	if err != nil {
		t.Fatalf("LoadSettingsStrict: %v", err)
	}
	cfg, ok, err := s.SecretConfig("SHARED_TOKEN")
	if err != nil || !ok {
		t.Fatalf("SecretConfig = (%+v, %v, %v)", cfg, ok, err)
	}
	wantHexDecode := strings.Contains(lastVal, "0a") // newline encoded as 0a in hex
	gotHexDecode := strings.Contains(cfg.Run, "xxd -r -p")
	if gotHexDecode != wantHexDecode {
		t.Fatalf("config lookup command %q does not match final keychain write (wantHexDecode=%v)", cfg.Run, wantHexDecode)
	}
}

func TestImagePinsIsolatedPerStore(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s1 := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	s2 := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})

	digest1 := "sha256:" + strings.Repeat("1", 64)
	digest2 := "sha256:" + strings.Repeat("2", 64)
	rec1 := api.ImageRecord{
		Ref:            "teamimg",
		Digest:         digest1,
		PlatformDigest: digest1,
		Arch:           "amd64",
		RootHash:       strings.Repeat("a", 64),
		DataBlocks:     64,
	}
	if err := s1.PinSavedImage("teamimg", "box-a", rec1, false); err != nil {
		t.Fatalf("s1.PinSavedImage: %v", err)
	}

	// s2 and DefaultStore must not see s1's pin.
	if err := s2.CheckSavedImageRef("teamimg", "box-b", false); err != nil {
		t.Fatalf("s2.CheckSavedImageRef leaked s1 pin: %v", err)
	}
	if d, _, err := s2.ResolvePinnedImageForHost("teamimg", "box-b"); err != nil || d != "" {
		t.Fatalf("s2.ResolvePinnedImageForHost = (%q, _, %v), want empty", d, err)
	}
	if _, err := os.Stat(DefaultStore().ImagesLockPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("DefaultStore images.lock should not exist, stat err = %v", err)
	}

	// EnsurePinnedImageForStart with WithStore(s1) sees s1's saved image, while s2 does not.
	pin1, err := EnsurePinnedImageForStart(WithStore(t.Context(), s1), Settings{}, "teamimg", "box-a", "amd64")
	if err != nil {
		t.Fatalf("EnsurePinnedImageForStart(s1): %v", err)
	}
	if pin1.Digest != digest1 || pin1.Entry.HostID != "box-a" {
		t.Fatalf("unexpected s1 pin: %+v", pin1)
	}

	// PrepareSessionImage with WithStore(s2) pins and records conversion strictly in s2.
	oldResolve := imageResolveFunc
	oldPlat := imageResolveDigestPlatformsFunc
	t.Cleanup(func() {
		imageResolveFunc = oldResolve
		imageResolveDigestPlatformsFunc = oldPlat
	})
	imageResolveFunc = func(_ context.Context, ref string) (*image.Resolved, error) {
		return &image.Resolved{
			Ref:             ref,
			Digest:          digest2,
			ManifestChecked: true,
		}, nil
	}
	imageResolveDigestPlatformsFunc = func(context.Context, string, string) (bool, map[string]string, error) {
		return false, nil, nil
	}
	conn := dialStubBridgeConn(t, "box-b", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpDoctor:
			return HostInfo{Arch: "amd64"}, nil
		case api.OpImagePull:
			return api.ImageRecord{
				Ref:            "example.com/acme/dev:1",
				Digest:         digest2,
				PlatformDigest: digest2,
				Arch:           "amd64",
				RootHash:       strings.Repeat("b", 64),
				DataBlocks:     32,
			}, nil
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	if _, err := conn.PrepareSessionImage(WithStore(t.Context(), s2), Settings{}, "example.com/acme/dev:1"); err != nil {
		t.Fatalf("PrepareSessionImage(s2): %v", err)
	}
	lf1, err := image.LoadLock(s1.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf1.Find("example.com/acme/dev:1"); ok {
		t.Fatal("s2 PrepareSessionImage leaked into s1 images.lock")
	}
	lf2, err := image.LoadLock(s2.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := lf2.Find("example.com/acme/dev:1"); !ok || e.Digest != digest2 {
		t.Fatalf("s2 images.lock missing expected pin: %+v", lf2)
	}

	// PrepareSessionImage with conn.Store set and no Store on ctx must use conn.Store, not DefaultStore.
	s3 := NewStore(Roots{ConfigDir: t.TempDir(), CacheDir: t.TempDir(), StateDir: t.TempDir()})
	conn.Store = s3
	if _, err := conn.PrepareSessionImage(context.Background(), Settings{}, "example.com/acme/dev:1"); err != nil {
		t.Fatalf("PrepareSessionImage(conn.Store): %v", err)
	}
	lf3, err := image.LoadLock(s3.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := lf3.Find("example.com/acme/dev:1"); !ok || e.Digest != digest2 {
		t.Fatalf("conn.Store images.lock missing expected pin: %+v", lf3)
	}
	lfDefault, err := image.LoadLock(DefaultStore().ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lfDefault.Find("example.com/acme/dev:1"); ok {
		t.Fatal("PrepareSessionImage(conn.Store) leaked pin into DefaultStore images.lock")
	}
}

func TestImageVerificationEmptyDigestDoctorErrorAndDefaultPin(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	pin := ImagePinResult{
		Ref:            "example.com/app:1",
		Digest:         digest,
		PlatformDigest: digest,
	}

	// Empty rec.Digest must be rejected instead of silently skipping equality.
	_, err := VerifyPulledImageRecord(t.Context(), pin, "amd64", api.ImageRecord{
		Ref:            pin.Ref,
		Digest:         "",
		PlatformDigest: digest,
		Arch:           "amd64",
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeDigest {
		t.Fatalf("empty rec.Digest err = %v, want %s", err, image.CodeDigest)
	}
	wantHint := brand.Name + " image pull " + ShellQuote("example.com/app:1") + " <host>"
	if ue.Hint != wantHint {
		t.Fatalf("hint = %q, want %q", ue.Hint, wantHint)
	}

	// PrepareSessionImage must propagate Doctor errors rather than dropping them.
	connErr := dialStubBridgeConn(t, "box", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpDoctor {
			return nil, &proto.Error{Code: "doctor_boom", Message: "doctor failed"}
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	if _, err := connErr.PrepareSessionImage(t.Context(), Settings{}, "example.com/app:1"); err == nil || !strings.Contains(err.Error(), "doctor failed") {
		t.Fatalf("PrepareSessionImage with Doctor error = %v, want doctor failed", err)
	}

	// Default image in PrepareSessionImage populates PlatformDigest via defaultPinResult.
	connDef := dialStubBridgeConn(t, "box", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpDoctor {
			return HostInfo{Arch: "amd64"}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	defPin, err := connDef.PrepareSessionImage(t.Context(), Settings{}, image.DefaultName)
	if err != nil {
		t.Fatalf("PrepareSessionImage(default): %v", err)
	}
	wantDef, err := image.DefaultForArch("amd64")
	if err != nil {
		t.Fatalf("DefaultForArch: %v", err)
	}
	if !defPin.IsDefault || defPin.PlatformDigest != wantDef.PlatformDigest {
		t.Fatalf("default pin = %+v, want PlatformDigest=%q", defPin, wantDef.PlatformDigest)
	}

	// LoadSavedImageIndexStrict surfaces corrupt images.lock errors.
	st := NewStore(Roots{ConfigDir: t.TempDir()})
	if err := os.WriteFile(st.ImagesLockPath(), []byte("[[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadSavedImageIndexStrict(); err == nil {
		t.Fatal("LoadSavedImageIndexStrict succeeded on corrupt images.lock, want error")
	}
}
