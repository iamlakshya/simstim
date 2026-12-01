package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
	"github.com/iamlakshya/simstim/internal/supply/sigstoretest"
)

type cliSigRegistry struct {
	srv       *httptest.Server
	host      string
	mu        sync.Mutex
	referrers map[string][]v1.Descriptor
}

func newCLISigRegistry(t *testing.T) *cliSigRegistry {
	t.Helper()
	base := registry.New()
	r := &cliSigRegistry{
		referrers: make(map[string][]v1.Descriptor),
	}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if idx := strings.Index(req.URL.Path, "/referrers/"); idx > 0 && strings.HasPrefix(req.URL.Path, "/v2/") {
			repo := strings.TrimPrefix(req.URL.Path[:idx], "/v2/")
			subj := req.URL.Path[idx+len("/referrers/"):]
			r.mu.Lock()
			descs := append([]v1.Descriptor(nil), r.referrers[repo+"@"+subj]...)
			r.mu.Unlock()
			im := v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: descs}
			raw, _ := json.Marshal(im)
			w.Header().Set("Content-Type", string(types.OCIImageIndex))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		base.ServeHTTP(w, req)
	}))
	t.Cleanup(r.srv.Close)
	r.host = strings.TrimPrefix(r.srv.URL, "http://")
	return r
}

func (r *cliSigRegistry) pushReferrerBundle(t *testing.T, repoPath, subjectDigest string, bundleJSON []byte) {
	t.Helper()
	layer := static.NewLayer(bundleJSON, types.MediaType(sigstore.SigstoreBundleMediaTypeV03))
	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.MediaType("application/vnd.oci.empty.v1+json"))
	img, err := mutate.AppendLayers(img, layer)
	if err != nil {
		t.Fatal(err)
	}
	annos := map[string]string{
		"dev.sigstore.bundle.content":      "dsse-envelope",
		sigstore.BundlePredicateAnnotation: sigstore.CosignSignPredicateType,
	}
	img = mutate.Annotations(img, annos).(v1.Image)
	d, _ := img.Digest()
	rawMan, _ := img.RawManifest()
	ref, err := name.ParseReference(fmt.Sprintf("%s/%s@%s", r.host, repoPath, d.String()), name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.referrers[repoPath+"@"+subjectDigest] = append(r.referrers[repoPath+"@"+subjectDigest], v1.Descriptor{
		MediaType:    types.OCIManifestSchema1,
		Size:         int64(len(rawMan)),
		Digest:       d,
		ArtifactType: sigstore.SigstoreBundleMediaTypeV03,
		Annotations:  annos,
	})
	r.mu.Unlock()
}

func (r *cliSigRegistry) pushLegacySig(t *testing.T, repoPath, subjectDigest string, sig sigstore.LegacyCosignSignature) {
	t.Helper()
	layer := static.NewLayer(sig.Payload, types.MediaType(sigstore.SimpleSigningMediaType))
	annos := map[string]string{
		"dev.cosignproject.cosign/signature":   sig.SignatureB64,
		"dev.sigstore.cosign/certificate":      sig.CertPEM,
		"dev.sigstore.cosign/bundle":           sig.BundleJSON,
		"dev.sigstore.cosign/rfc3161timestamp": sig.RFC3161TimestampJSON,
	}
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: layer, Annotations: annos})
	if err != nil {
		t.Fatal(err)
	}
	hexPart := strings.TrimPrefix(subjectDigest, "sha256:")
	tagRef, err := name.ParseReference(fmt.Sprintf("%s/%s:sha256-%s.sig", r.host, repoPath, hexPart), name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagRef, img); err != nil {
		t.Fatal(err)
	}
}

func pushArchImage(t *testing.T, arch, content string) v1.Image {
	t.Helper()
	var tbuf bytes.Buffer
	tw := tar.NewWriter(&tbuf)
	_ = tw.WriteHeader(&tar.Header{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "etc/hello", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))})
	_, _ = io.WriteString(tw, content)
	_ = tw.Close()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write(tbuf.Bytes())
		_ = zw.Close()
		return io.NopCloser(bytes.NewReader(gz.Bytes())), nil
	}, tarball.WithMediaType(types.OCILayer), tarball.WithCompressedCaching)
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := img.ConfigFile()
	cfg = cfg.DeepCopy()
	cfg.OS = "linux"
	cfg.Architecture = arch
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func writeImagePolicyConfig(t *testing.T, identity, issuer, trustedRoot string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("[sandbox.image_policy]\n")
	if identity != "" {
		fmt.Fprintf(&b, "identity = %q\n", identity)
	}
	if issuer != "" {
		fmt.Fprintf(&b, "issuer = %q\n", issuer)
	}
	if trustedRoot != "" {
		fmt.Fprintf(&b, "trusted_root = %q\n", trustedRoot)
	}
	path := filepath.Join(client.ConfigDir(), "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestImagePullEnforcesImagePolicyAndPinsOnStart(t *testing.T) {
	newTestHost(t)
	reg := newCLISigRegistry(t)
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"

	writeImagePolicyConfig(t, wantID, wantIssuer, auth.TrustedRootPath)

	refStr := reg.host + "/acme/dev:1"
	d1 := pushTestImage(t, reg.srv.URL, "acme/dev:1", "v1")

	// 1. Unsigned image fails with image_signature (KindRefused) and leaves images.lock unpinned.
	_, _, err := runApart(t, "image", "pull", refStr, "box")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature || ue.Kind != client.KindRefused {
		t.Fatalf("unsigned pull err = %T %v, want UserError{Code:%s, Kind:%v}", err, err, image.CodeSignature, client.KindRefused)
	}
	lf, err := image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.Find(refStr); ok {
		t.Fatalf("unsigned image must not be pinned in images.lock: %+v", lf)
	}

	// 2. Wrong identity fails with image_signature naming actual and wanted identities.
	reg.pushReferrerBundle(t, "acme/dev", d1, auth.SignBundleV03(t, "ci@example.com", wantIssuer, d1))
	_, _, err = runApart(t, "image", "pull", refStr, "box")
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature || !strings.Contains(ue.Msg, "ci@example.com") || !strings.Contains(ue.Msg, wantID) {
		t.Fatalf("wrong identity pull err = %v, want %s naming ci@example.com and %s", err, image.CodeSignature, wantID)
	}

	// 3. Matching OCI 1.1 referrer signature passes, pins d1, and records signed_by + policy + root_hash.
	reg.pushReferrerBundle(t, "acme/dev", d1, auth.SignBundleV03(t, wantID, wantIssuer, d1))
	out := okJSON(t, "image", "pull", refStr, "box", "--json")
	var rec api.ImageRecord
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("decode image pull json: %v\n%s", err, out)
	}
	if rec.PlatformDigest != d1 || rec.RootHash == "" {
		t.Fatalf("unexpected pulled record: %+v", rec)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := lf.Find(refStr)
	if !ok || entry.Digest != d1 || entry.SignedBy != wantID || entry.Policy == "" {
		t.Fatalf("images.lock entry after signed pull = %+v, want digest=%s signed_by=%s non-empty policy", entry, d1, wantID)
	}

	// 4. Tag moves to d2 on the registry:
	//    - EnsurePinnedImageForStart (`new --image`) keeps using d1 WITHOUT re-resolving the tag!
	//    - `image pull --update` to unsigned d2 fails with image_signature and keeps d1 pinned!
	d2 := pushTestImage(t, reg.srv.URL, "acme/dev:1", "v2")
	settings, err := client.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	pinStart, err := client.EnsurePinnedImageForStart(t.Context(), settings, refStr, "box", runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedImageForStart after tag moved: %v", err)
	}
	if pinStart.Digest != d1 {
		t.Fatalf("start resolved moved tag to %s, want existing pin %s", pinStart.Digest, d1)
	}

	_, _, err = runApart(t, "image", "pull", refStr, "box", "--update")
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature {
		t.Fatalf("pull --update unsigned err = %v, want %s", err, image.CodeSignature)
	}
	lf, _ = image.LoadLock(client.ImagesLockPath())
	if cur, ok := lf.Find(refStr); !ok || cur.Digest != d1 {
		t.Fatalf("failed --update altered images.lock pin: %+v", cur)
	}

	// 5. Sign d2 with a legacy .sig tag -> `image pull --update` succeeds and moves pin to d2!
	reg.pushLegacySig(t, "acme/dev", d2, auth.SignLegacy(t, wantID, wantIssuer, reg.host+"/acme/dev", d2))
	out2 := okJSON(t, "image", "pull", refStr, "box", "--update", "--json")
	if err := json.Unmarshal([]byte(out2), &rec); err != nil || rec.PlatformDigest != d2 {
		t.Fatalf("signed --update pull = %+v (err=%v), want digest %s", rec, err, d2)
	}

	// 6. Changing [sandbox.image_policy] (identity or issuer) invalidates the recorded policy hash and forces re-verification.
	writeImagePolicyConfig(t, "other@example.com", wantIssuer, auth.TrustedRootPath)
	changedSettings, err := client.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.EnsurePinnedImageForStart(t.Context(), changedSettings, refStr, "box", runtime.GOARCH)
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature || !strings.Contains(ue.Msg, "other@example.com") {
		t.Fatalf("start after identity policy change err = %v, want %s wanting other@example.com", err, image.CodeSignature)
	}
	writeImagePolicyConfig(t, wantID, "https://token.actions.githubusercontent.com", auth.TrustedRootPath)
	wrongIssuerSettings, err := client.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.EnsurePinnedImageForStart(t.Context(), wrongIssuerSettings, refStr, "box", runtime.GOARCH)
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature || !strings.Contains(ue.Msg, "token.actions.githubusercontent.com") {
		t.Fatalf("start after issuer policy change err = %v, want %s wanting GitHub issuer", err, image.CodeSignature)
	}

	// 7. Unknown Sigstore key (embedded public-good root against test CA) fails hinting trusted_root.
	writeImagePolicyConfig(t, wantID, wantIssuer, "")
	embeddedSettings, err := client.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.EnsurePinnedImageForStart(t.Context(), embeddedSettings, refStr, "box", runtime.GOARCH)
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature || !strings.Contains(ue.Hint, "trusted_root") {
		t.Fatalf("embedded root vs test CA err = %v, want %s with trusted_root hint", err, image.CodeSignature)
	}
}

func TestStartMultiArchPlatformSignatureAndUnpinnedStart(t *testing.T) {
	newTestHost(t)
	reg := newCLISigRegistry(t)
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"
	writeImagePolicyConfig(t, wantID, wantIssuer, auth.TrustedRootPath)

	amdImg := pushArchImage(t, "amd64", "multi-start")
	armImg := pushArchImage(t, "arm64", "multi-start")
	amdDigest, _ := amdImg.Digest()

	idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	idx = mutate.AppendManifests(idx,
		mutate.IndexAddendum{Add: amdImg, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: armImg, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	idxDigest, _ := idx.Digest()
	refStr := reg.host + "/acme/multi:1"
	idxRef, err := name.ParseReference(refStr, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(idxRef, idx); err != nil {
		t.Fatal(err)
	}

	// Sign ONLY the amd64 manifest.
	reg.pushReferrerBundle(t, "acme/multi", amdDigest.String(), auth.SignBundleV03(t, wantID, wantIssuer, amdDigest.String()))

	settings, err := client.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	// First start on amd64 pins the index and records the platform signature under [[image.platform]].
	pinAmd, err := client.EnsurePinnedImageForStart(t.Context(), settings, refStr, "box", "amd64")
	if err != nil {
		t.Fatalf("EnsurePinnedImageForStart(amd64): %v", err)
	}
	if !pinAmd.NewlyPinned || pinAmd.Digest != idxDigest.String() {
		t.Fatalf("unexpected amd64 start pin: %+v", pinAmd)
	}
	if pinAmd.Entry.SignedBy != "" {
		t.Fatalf("platform-only signature must not set top-level [[image]].signed_by: %+v", pinAmd.Entry)
	}
	if p, ok := pinAmd.Entry.Platform("amd64"); !ok || p.SignedBy != wantID || p.Policy == "" {
		t.Fatalf("expected amd64 platform signature in images.lock: %+v", pinAmd.Entry)
	}

	// Starting the same pinned index on arm64 must re-check and fail with image_signature.
	_, err = client.EnsurePinnedImageForStart(t.Context(), settings, refStr, "arm-box", "arm64")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature {
		t.Fatalf("EnsurePinnedImageForStart(arm64) err = %v, want %s", err, image.CodeSignature)
	}
}

func TestConfigCheckImagePolicyValidation(t *testing.T) {
	hosttest.New(t)
	auth := sigstoretest.NewAuthority(t)

	// Valid [sandbox.image_policy] with custom trusted_root passes.
	valid := fmt.Sprintf(`
[sandbox.image_policy]
identity = "release@example.com"
issuer = "https://accounts.google.com"
trusted_root = %q
`, auth.TrustedRootPath)
	writeConfigFiles(t, valid, "")
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 {
		t.Fatalf("valid image_policy exited %d\nstdout=%s\nstderr=%s", code, out, errOut)
	}

	// Missing issuer fails.
	writeConfigFiles(t, "[sandbox.image_policy]\nidentity = \"release@example.com\"\n", "")
	out, errOut, code = runConfigCheckMain(t, "config", "check")
	if code == 0 || !strings.Contains(out+"\n"+errOut, "sandbox.image_policy.issuer") {
		t.Fatalf("missing issuer: code=%d output=%s\n%s", code, out, errOut)
	}

	// Non-HTTPS issuer and missing trusted_root both fail.
	bad := fmt.Sprintf(`
[sandbox.image_policy]
identity = "release@example.com"
issuer = "http://accounts.google.com"
trusted_root = %q
`, filepath.Join(t.TempDir(), "does-not-exist.json"))
	writeConfigFiles(t, bad, "")
	out, errOut, code = runConfigCheckMain(t, "config", "check")
	combined := out + "\n" + errOut
	if code == 0 || !strings.Contains(combined, "https://") || !strings.Contains(combined, "trusted_root") {
		t.Fatalf("bad image_policy: code=%d output=%s", code, combined)
	}

	// trusted_root alone without identity/issuer succeeds with a warning.
	warnOnly := fmt.Sprintf("[sandbox.image_policy]\ntrusted_root = %q\n", auth.TrustedRootPath)
	writeConfigFiles(t, warnOnly, "")
	out, errOut, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 || !strings.Contains(out, "image_policy_inactive") {
		t.Fatalf("trusted_root-only warning: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
}

func TestNewImageUsesExistingPinAndSendsPinnedDigest(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = append(tr.Features, "sandbox", "policy")
	if err := saveHost(t.Context(), client.Host{
		Name:      "box",
		Trusted:   true,
		WallFloor: "process",
		Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
		Prepared: &client.HostPrepared{
			Level: "process",
			Arch:  "amd64",
		},
	}); err != nil {
		t.Fatal(err)
	}

	reg := newCLISigRegistry(t)
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"
	writeImagePolicyConfig(t, wantID, wantIssuer, auth.TrustedRootPath)

	refStr := reg.host + "/acme/newpin:1"
	d1 := pushTestImage(t, reg.srv.URL, "acme/newpin:1", "first-start")

	// Unsigned start fails with image_signature before sending OpNew to the host.
	_, _, err := runApart(t, "new", "box", "--wall", "process", "--image", refStr, "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature {
		t.Fatalf("unsigned new --image err = %v, want %s", err, image.CodeSignature)
	}

	// Sign d1 -> first `new --image` pins d1, prints "Pinned ...", and sends d1 to the host.
	var seenNew []api.NewArgs
	tr.OnNew = func(a api.NewArgs) { seenNew = append(seenNew, a) }
	reg.pushReferrerBundle(t, "acme/newpin", d1, auth.SignBundleV03(t, wantID, wantIssuer, d1))
	_, said, err := runApart(t, "new", "box", "--wall", "process", "--image", refStr, "--detach")
	if err != nil {
		t.Fatalf("first signed new --image: %v", err)
	}
	if !strings.Contains(said, "Pinned ") {
		t.Fatalf("expected Pinned notice on first start, got %q", said)
	}
	if len(seenNew) != 1 || seenNew[0].Image != d1 {
		t.Fatalf("first OpNew seen = %+v, want pinned digest %q", seenNew, d1)
	}

	// Tag moves on the registry to unsigned d2 -> second `new --image` NEVER
	// re-resolves the tag and still sends d1 to the host.
	_ = pushTestImage(t, reg.srv.URL, "acme/newpin:1", "moved-unsigned")
	_, _, err = runApart(t, "new", "box", "--wall", "process", "--image", refStr, "--detach")
	if err != nil {
		t.Fatalf("second new --image after tag moved: %v", err)
	}
	if len(seenNew) != 2 || seenNew[1].Image != d1 {
		t.Fatalf("second OpNew seen = %+v, want original pin %q", seenNew, d1)
	}
}

func TestSpoofedHostImagePullReplyRejected(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = append(tr.Features, "images", "sandbox", "policy")
	tr.Answers = map[string]any{
		api.OpDoctor: api.HostInfo{Arch: "amd64"},
	}
	if err := saveHost(t.Context(), client.Host{
		Name:      "box",
		Trusted:   true,
		WallFloor: "process",
		Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
		Prepared:  &client.HostPrepared{Level: "process", Arch: "amd64"},
	}); err != nil {
		t.Fatal(err)
	}

	reg := newCLISigRegistry(t)
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"
	writeImagePolicyConfig(t, wantID, wantIssuer, auth.TrustedRootPath)

	amdImg := pushArchImage(t, "amd64", "multi-spoof-amd")
	armImg := pushArchImage(t, "arm64", "multi-spoof-arm")
	amdDigest, _ := amdImg.Digest()
	idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	idx = mutate.AppendManifests(idx,
		mutate.IndexAddendum{Add: amdImg, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: armImg, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	idxDigest, _ := idx.Digest()
	refStr := reg.host + "/acme/spoof:1"
	idxRef, err := name.ParseReference(refStr, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(idxRef, idx); err != nil {
		t.Fatal(err)
	}
	// Index-signed image: [[image.platform]] does not exist yet in images.lock.
	reg.pushReferrerBundle(t, "acme/spoof", idxDigest.String(), auth.SignBundleV03(t, wantID, wantIssuer, idxDigest.String()))

	evilDigest := "sha256:" + strings.Repeat("e", 64)
	var seenNew []api.NewArgs
	tr.OnNew = func(a api.NewArgs) { seenNew = append(seenNew, a) }

	// 1. Host returns spoofed PlatformDigest on `image pull`: must fail with digest_mismatch and NOT poison images.lock.
	tr.Answers[api.OpImagePull] = api.ImageRecord{
		Ref:            refStr,
		Digest:         idxDigest.String(),
		PlatformDigest: evilDigest,
		Arch:           "amd64",
		RootHash:       strings.Repeat("1", 64),
	}
	_, _, err = runApart(t, "image", "pull", refStr, "box")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeDigest {
		t.Fatalf("spoofed PlatformDigest image pull err = %v, want %s", err, image.CodeDigest)
	}
	lf, err := image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, found := lf.FindByDigest(evilDigest); found {
		t.Fatalf("spoofed PlatformDigest poisoned images.lock: %+v", lf)
	}

	// 2. Host returns wrong Arch on `image pull`: must fail with digest_mismatch.
	tr.Answers[api.OpImagePull] = api.ImageRecord{
		Ref:            refStr,
		Digest:         idxDigest.String(),
		PlatformDigest: amdDigest.String(),
		Arch:           "arm64",
		RootHash:       strings.Repeat("1", 64),
	}
	_, _, err = runApart(t, "image", "pull", refStr, "box")
	if !errors.As(err, &ue) || ue.Code != image.CodeDigest {
		t.Fatalf("spoofed Arch image pull err = %v, want %s", err, image.CodeDigest)
	}

	// 3. Host returns spoofed PlatformDigest during `new --image` (PrepareSessionImage):
	//    must refuse with digest_mismatch, never send OpNew, and never poison images.lock.
	tr.Answers[api.OpImagePull] = api.ImageRecord{
		Ref:            refStr,
		Digest:         idxDigest.String(),
		PlatformDigest: evilDigest,
		Arch:           "amd64",
		RootHash:       strings.Repeat("2", 64),
	}
	_, _, err = runApart(t, "new", "box", "--wall", "process", "--image", refStr, "--detach")
	if !errors.As(err, &ue) || ue.Code != image.CodeDigest {
		t.Fatalf("spoofed PlatformDigest new --image err = %v, want %s", err, image.CodeDigest)
	}
	if len(seenNew) != 0 {
		t.Fatalf("OpNew was sent despite spoofed host pull reply: %+v", seenNew)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, found := lf.FindByDigest(evilDigest); found {
		t.Fatalf("spoofed PlatformDigest on new --image poisoned images.lock: %+v", lf)
	}

	// 4. Host returns the genuine laptop-verified PlatformDigest -> succeeds and sends amdDigest to OpNew.
	tr.Answers[api.OpImagePull] = api.ImageRecord{
		Ref:            refStr,
		Digest:         idxDigest.String(),
		PlatformDigest: amdDigest.String(),
		Arch:           "amd64",
		RootHash:       strings.Repeat("3", 64),
	}
	_, _, err = runApart(t, "new", "box", "--wall", "process", "--image", refStr, "--detach")
	if err != nil {
		t.Fatalf("honest new --image: %v", err)
	}
	if len(seenNew) != 1 || seenNew[0].Image != amdDigest.String() {
		t.Fatalf("OpNew received %+v, want laptop-verified platform digest %s", seenNew, amdDigest)
	}
}

func TestInvalidOrPartialImagePolicyFailsClosed(t *testing.T) {
	newTestHost(t)
	reg := newCLISigRegistry(t)
	refStr := reg.host + "/acme/partial:1"
	_ = pushTestImage(t, reg.srv.URL, "acme/partial:1", "unsigned")

	missingRoot := filepath.Join(t.TempDir(), "does-not-exist.json")
	cases := []struct {
		name        string
		identity    string
		issuer      string
		trustedRoot string
	}{
		{name: "identity-only", identity: "release@example.com"},
		{name: "issuer-only", issuer: "https://accounts.google.com"},
		{name: "invalid-trusted-root-alone", trustedRoot: missingRoot},
		{name: "invalid-trusted-root-with-policy", identity: "release@example.com", issuer: "https://accounts.google.com", trustedRoot: missingRoot},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeImagePolicyConfig(t, tc.identity, tc.issuer, tc.trustedRoot)
			settings, err := client.LoadSettingsStrict()
			if err != nil {
				t.Fatalf("LoadSettingsStrict: %v", err)
			}

			// 1. `image pull` refuses instead of failing open.
			_, _, err = runApart(t, "image", "pull", refStr, "box")
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != image.CodeSignature || ue.Kind != client.KindRefused || !strings.Contains(ue.Hint, "config check") {
				t.Fatalf("image pull err = %T %+v, want image_signature KindRefused with config check hint", err, err)
			}

			// 2. EnsurePinnedImageForStart refuses instead of failing open.
			_, err = client.EnsurePinnedImageForStart(t.Context(), settings, refStr, "box", runtime.GOARCH)
			if !errors.As(err, &ue) || ue.Code != image.CodeSignature || ue.Kind != client.KindRefused || !strings.Contains(ue.Hint, "config check") {
				t.Fatalf("EnsurePinnedImageForStart err = %T %+v, want image_signature KindRefused with config check hint", err, err)
			}

			// 3. Nothing was pinned in images.lock.
			lf, err := image.LoadLock(client.ImagesLockPath())
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := lf.Find(refStr); ok {
				t.Fatalf("partial/invalid policy pinned image in images.lock: %+v", lf)
			}
		})
	}
}

func TestConnEnsureSessionImageStrictConfigAndPolicyCacheInvalidation(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = append(tr.Features, "sandbox", "policy")
	h := client.Host{
		Name:      "box",
		Trusted:   true,
		WallFloor: "process",
		Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
		Prepared:  &client.HostPrepared{Level: "process", Arch: "amd64"},
	}
	if err := saveHost(t.Context(), h); err != nil {
		t.Fatal(err)
	}

	reg := newCLISigRegistry(t)
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"

	refStr := reg.host + "/acme/cache:1"
	d1 := pushTestImage(t, reg.srv.URL, "acme/cache:1", "cached")
	reg.pushReferrerBundle(t, "acme/cache", d1, auth.SignBundleV03(t, wantID, wantIssuer, d1))

	conn, err := client.Dial(t.Context(), h, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// 1. Start once with no image_policy -> succeeds and caches d1 under empty policyHash.
	if _, err := conn.NewSession(t.Context(), client.NewArgs{
		Agent: "claude",
		Wall:  "process",
		Image: refStr,
	}); err != nil {
		t.Fatalf("initial NewSession (no policy): %v", err)
	}

	// 2. Break config.toml syntax -> direct NewSession on the SAME Conn with cached d1 MUST fail closed.
	cfgPath := filepath.Join(client.ConfigDir(), "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[sandbox.image_policy\nbroken = \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.NewSession(t.Context(), client.NewArgs{
		Agent: "claude",
		Wall:  "process",
		Image: d1,
	}); err == nil {
		t.Fatal("NewSession succeeded with broken config.toml on cached digest")
	}

	// 3. Add a strict policy requiring a different identity -> SAME Conn with cached d1 MUST invalidate cache and refuse.
	writeImagePolicyConfig(t, "other@example.com", wantIssuer, auth.TrustedRootPath)
	_, err = conn.NewSession(t.Context(), client.NewArgs{
		Agent: "claude",
		Wall:  "process",
		Image: d1,
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature {
		t.Fatalf("NewSession after policy change on cached digest err = %v, want %s", err, image.CodeSignature)
	}

	// 4. Switch to matching policy -> SAME Conn succeeds and caches d1 under new policyHash.
	writeImagePolicyConfig(t, wantID, wantIssuer, auth.TrustedRootPath)
	if _, err := conn.NewSession(t.Context(), client.NewArgs{
		Agent: "claude",
		Wall:  "process",
		Image: d1,
	}); err != nil {
		t.Fatalf("NewSession with matching policy: %v", err)
	}

	// 5. Partial/invalid policy on SAME Conn -> MUST invalidate cache and fail closed with image_signature.
	writeImagePolicyConfig(t, wantID, "", auth.TrustedRootPath)
	_, err = conn.NewSession(t.Context(), client.NewArgs{
		Agent: "claude",
		Wall:  "process",
		Image: d1,
	})
	if !errors.As(err, &ue) || ue.Code != image.CodeSignature {
		t.Fatalf("NewSession with partial policy on cached digest err = %v, want %s", err, image.CodeSignature)
	}
}
