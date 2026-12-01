package image

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
	"github.com/iamlakshya/simstim/internal/supply/sigstoretest"
)

type sigTestRegistry struct {
	srv           *httptest.Server
	host          string
	disableRefAPI bool
	refAPIStatus  int
	mu            sync.Mutex
	referrers     map[string][]v1.Descriptor // key: repo + "@" + subjectDigest
}

func newSigTestRegistry(t *testing.T, disableRefAPI bool, refAPIStatus int) *sigTestRegistry {
	t.Helper()
	base := registry.New()
	tr := &sigTestRegistry{
		disableRefAPI: disableRefAPI,
		refAPIStatus:  refAPIStatus,
		referrers:     make(map[string][]v1.Descriptor),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if idx := strings.Index(r.URL.Path, "/referrers/"); idx > 0 && strings.HasPrefix(r.URL.Path, "/v2/") {
			if tr.disableRefAPI {
				status := tr.refAPIStatus
				if status == 0 {
					status = http.StatusNotFound
				}
				w.WriteHeader(status)
				return
			}
			repo := strings.TrimPrefix(r.URL.Path[:idx], "/v2/")
			subj := r.URL.Path[idx+len("/referrers/"):]
			tr.mu.Lock()
			descs := append([]v1.Descriptor(nil), tr.referrers[repo+"@"+subj]...)
			tr.mu.Unlock()
			idxManifest := v1.IndexManifest{
				SchemaVersion: 2,
				MediaType:     types.OCIImageIndex,
				Manifests:     descs,
			}
			raw, _ := json.Marshal(idxManifest)
			w.Header().Set("Content-Type", string(types.OCIImageIndex))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		base.ServeHTTP(w, r)
	})
	tr.srv = httptest.NewServer(handler)
	t.Cleanup(tr.srv.Close)
	tr.host = strings.TrimPrefix(tr.srv.URL, "http://")
	return tr
}

func (tr *sigTestRegistry) pushReferrerBundle(t *testing.T, repoPath, subjectDigest string, bundleJSON []byte, predicateType string, useFallbackTag bool) {
	t.Helper()
	layer := static.NewLayer(bundleJSON, types.MediaType(sigstore.SigstoreBundleMediaTypeV03))
	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.MediaType("application/vnd.oci.empty.v1+json"))
	img, err := mutate.AppendLayers(img, layer)
	if err != nil {
		t.Fatal(err)
	}
	annos := map[string]string{
		"dev.sigstore.bundle.content": "dsse-envelope",
	}
	if predicateType != "" {
		annos[sigstore.BundlePredicateAnnotation] = predicateType
	}
	img = mutate.Annotations(img, annos).(v1.Image)
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rawMan, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}

	ref, err := name.ParseReference(fmt.Sprintf("%s/%s@%s", tr.host, repoPath, d.String()), name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("write referrer bundle manifest: %v", err)
	}

	desc := v1.Descriptor{
		MediaType:    types.OCIManifestSchema1,
		Size:         int64(len(rawMan)),
		Digest:       d,
		ArtifactType: sigstore.SigstoreBundleMediaTypeV03,
		Annotations:  annos,
	}

	tr.mu.Lock()
	tr.referrers[repoPath+"@"+subjectDigest] = append(tr.referrers[repoPath+"@"+subjectDigest], desc)
	all := append([]v1.Descriptor(nil), tr.referrers[repoPath+"@"+subjectDigest]...)
	tr.mu.Unlock()

	if useFallbackTag {
		hexPart := strings.TrimPrefix(subjectDigest, "sha256:")
		idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
		for _, item := range all {
			idx = mutate.AppendManifests(idx, mutate.IndexAddendum{
				Add: img,
				Descriptor: v1.Descriptor{
					MediaType:    item.MediaType,
					Size:         item.Size,
					Digest:       item.Digest,
					ArtifactType: item.ArtifactType,
					Annotations:  item.Annotations,
				},
			})
		}
		tagRef, err := name.ParseReference(fmt.Sprintf("%s/%s:sha256-%s", tr.host, repoPath, hexPart), name.Insecure)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.WriteIndex(tagRef, idx); err != nil {
			t.Fatalf("write referrers fallback tag: %v", err)
		}
	}
}

func (tr *sigTestRegistry) pushLegacySig(t *testing.T, repoPath, subjectDigest string, sig sigstore.LegacyCosignSignature) {
	t.Helper()
	layer := static.NewLayer(sig.Payload, types.MediaType(sigstore.SimpleSigningMediaType))
	annos := map[string]string{
		cosignAnnotationSig:    sig.SignatureB64,
		cosignAnnotationCert:   sig.CertPEM,
		cosignAnnotationBundle: sig.BundleJSON,
	}
	if sig.RFC3161TimestampJSON != "" {
		annos[cosignAnnotationTimestamp] = sig.RFC3161TimestampJSON
	}
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       layer,
		Annotations: annos,
	})
	if err != nil {
		t.Fatal(err)
	}
	hexPart := strings.TrimPrefix(subjectDigest, "sha256:")
	tagRef, err := name.ParseReference(fmt.Sprintf("%s/%s:sha256-%s.sig", tr.host, repoPath, hexPart), name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagRef, img); err != nil {
		t.Fatalf("write legacy .sig tag: %v", err)
	}
}

func pushSimpleSingleImage(t *testing.T, regHost, repoTag string) string {
	t.Helper()
	img := makePlatformImage(t, "amd64", "hello")
	ref, err := name.ParseReference(regHost+"/"+repoTag, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

func makePlatformImage(t *testing.T, arch, seed string) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte(seed+"-"+arch), types.OCILayer))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.DeepCopy()
	cfg.OS = "linux"
	cfg.Architecture = arch
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestVerifyImageSignatureReferrersFallbackLegacyAndErrors(t *testing.T) {
	ctx := context.Background()
	auth := sigstoretest.NewAuthority(t)
	otherAuth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"
	pol := sigstore.ImagePolicy{
		Identity:    wantID,
		Issuer:      wantIssuer,
		TrustedRoot: auth.TrustedRootPath,
	}

	// 1. OCI 1.1 referrers API bundle (with an unrelated SPDX attestation referrer that must be skipped).
	reg := newSigTestRegistry(t, false, 0)
	dRef := pushSimpleSingleImage(t, reg.host, "acme/dev:v1")
	refStr := reg.host + "/acme/dev:v1"
	reg.pushReferrerBundle(t, "acme/dev", dRef, auth.SignBundleWithPredicate(t, "scanner@example.com", wantIssuer, dRef, "https://spdx.dev/Document"), "https://spdx.dev/Document", false)
	reg.pushReferrerBundle(t, "acme/dev", dRef, auth.SignBundleV03(t, wantID, wantIssuer, dRef), sigstore.CosignSignPredicateType, false)

	sig, err := VerifyImageSignature(ctx, refStr, dRef, "amd64", nil, pol, PullOptions{Insecure: true})
	if err != nil {
		t.Fatalf("VerifyImageSignature(referrers API): %v", err)
	}
	if sig.SignedBy != wantID || sig.Arch != "" || sig.Policy == "" {
		t.Fatalf("unexpected LockSignature from referrers API: %+v", sig)
	}

	// 2. OCI 1.1 referrers fallback tag schema (sha256-<hex>) when /referrers/ returns 405.
	regFallback := newSigTestRegistry(t, true, http.StatusMethodNotAllowed)
	dFallback := pushSimpleSingleImage(t, regFallback.host, "acme/fb:v1")
	regFallback.pushReferrerBundle(t, "acme/fb", dFallback, auth.SignBundleV03(t, wantID, wantIssuer, dFallback), sigstore.CosignSignPredicateType, true)

	sigFB, err := VerifyImageSignature(ctx, regFallback.host+"/acme/fb:v1", dFallback, "amd64", nil, pol, PullOptions{Insecure: true})
	if err != nil {
		t.Fatalf("VerifyImageSignature(referrers fallback tag): %v", err)
	}
	if sigFB.SignedBy != wantID {
		t.Fatalf("unexpected fallback LockSignature: %+v", sigFB)
	}

	// 3. Legacy cosign .sig tag (sha256-<hex>.sig).
	dLegacy := pushSimpleSingleImage(t, reg.host, "acme/legacy:v1")
	legacySig := auth.SignLegacy(t, wantID, wantIssuer, reg.host+"/acme/legacy", dLegacy)
	reg.pushLegacySig(t, "acme/legacy", dLegacy, legacySig)

	sigLegacy, err := VerifyImageSignature(ctx, reg.host+"/acme/legacy:v1", dLegacy, "amd64", nil, pol, PullOptions{Insecure: true})
	if err != nil {
		t.Fatalf("VerifyImageSignature(legacy .sig): %v", err)
	}
	if sigLegacy.SignedBy != wantID {
		t.Fatalf("unexpected legacy LockSignature: %+v", sigLegacy)
	}

	// 4. Missing signature -> image_signature naming missing signature.
	dUnsigned := pushSimpleSingleImage(t, reg.host, "acme/unsigned:v1")
	_, err = VerifyImageSignature(ctx, reg.host+"/acme/unsigned:v1", dUnsigned, "amd64", nil, pol, PullOptions{Insecure: true})
	ie, ok := AsError(err)
	if !ok || ie.Code != CodeSignature || !strings.Contains(ie.Message, "has no signature") {
		t.Fatalf("missing signature err = %v, want %s 'has no signature'", err, CodeSignature)
	}

	// 5. Wrong identity -> image_signature naming actual signer and wanted identity.
	dWrongID := pushSimpleSingleImage(t, reg.host, "acme/wrongid:v1")
	reg.pushReferrerBundle(t, "acme/wrongid", dWrongID, auth.SignBundleV03(t, "ci@example.com", wantIssuer, dWrongID), sigstore.CosignSignPredicateType, false)
	_, err = VerifyImageSignature(ctx, reg.host+"/acme/wrongid:v1", dWrongID, "amd64", nil, pol, PullOptions{Insecure: true})
	ie, ok = AsError(err)
	if !ok || ie.Code != CodeSignature || !strings.Contains(ie.Message, "ci@example.com") || !strings.Contains(ie.Message, wantID) {
		t.Fatalf("wrong identity err = %v, want %s naming ci@example.com and %s", err, CodeSignature, wantID)
	}

	// 6. Unknown Sigstore key -> image_signature hinting to update or set trusted_root.
	dUnknownKey := pushSimpleSingleImage(t, reg.host, "acme/unknownkey:v1")
	reg.pushReferrerBundle(t, "acme/unknownkey", dUnknownKey, otherAuth.SignBundleV03(t, wantID, wantIssuer, dUnknownKey), sigstore.CosignSignPredicateType, false)
	_, err = VerifyImageSignature(ctx, reg.host+"/acme/unknownkey:v1", dUnknownKey, "amd64", nil, pol, PullOptions{Insecure: true})
	ie, ok = AsError(err)
	if !ok || ie.Code != CodeSignature || !strings.Contains(ie.Message, "Sigstore key") || !strings.Contains(ie.Hint, "trusted_root") {
		t.Fatalf("unknown key err = %v, want %s naming Sigstore key and trusted_root", err, CodeSignature)
	}
}

func TestVerifyImageSignatureMultiArchPlatformCoverage(t *testing.T) {
	ctx := context.Background()
	auth := sigstoretest.NewAuthority(t)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"
	pol := sigstore.ImagePolicy{
		Identity:    wantID,
		Issuer:      wantIssuer,
		TrustedRoot: auth.TrustedRootPath,
	}

	reg := newSigTestRegistry(t, false, 0)
	amdImg := makePlatformImage(t, "amd64", "multi-platform")
	armImg := makePlatformImage(t, "arm64", "multi-platform")
	amdDigest, _ := amdImg.Digest()

	idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	idx = mutate.AppendManifests(idx,
		mutate.IndexAddendum{
			Add: amdImg,
			Descriptor: v1.Descriptor{
				Platform: &v1.Platform{OS: "linux", Architecture: "amd64"},
			},
		},
		mutate.IndexAddendum{
			Add: armImg,
			Descriptor: v1.Descriptor{
				Platform: &v1.Platform{OS: "linux", Architecture: "arm64"},
			},
		},
	)
	idxDigest, _ := idx.Digest()
	refStr := reg.host + "/acme/multi:v1"
	idxRef, err := name.ParseReference(refStr, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(idxRef, idx); err != nil {
		t.Fatal(err)
	}

	// Sign ONLY the amd64 platform manifest (not the index, not arm64).
	reg.pushReferrerBundle(t, "acme/multi", amdDigest.String(), auth.SignBundleV03(t, wantID, wantIssuer, amdDigest.String()), sigstore.CosignSignPredicateType, false)

	// Passing nil platforms forces ResolveDigestPlatforms by pinned digest.
	sigAmd, err := VerifyImageSignature(ctx, refStr, idxDigest.String(), "amd64", nil, pol, PullOptions{Insecure: true})
	if err != nil {
		t.Fatalf("VerifyImageSignature(amd64-only signed, arch=amd64): %v", err)
	}
	if sigAmd.Arch != "amd64" || sigAmd.PlatformDigest != amdDigest.String() || sigAmd.SignedBy != wantID {
		t.Fatalf("unexpected platform LockSignature: %+v", sigAmd)
	}

	// arm64 must FAIL with image_signature because only amd64 is signed.
	_, err = VerifyImageSignature(ctx, refStr, idxDigest.String(), "arm64", nil, pol, PullOptions{Insecure: true})
	ie, ok := AsError(err)
	if !ok || ie.Code != CodeSignature {
		t.Fatalf("VerifyImageSignature(amd64-only signed, arch=arm64) err = %v, want %s", err, CodeSignature)
	}

	// Now sign the index digest itself -> covers BOTH amd64 and arm64.
	reg.pushReferrerBundle(t, "acme/multi", idxDigest.String(), auth.SignBundleV03(t, wantID, wantIssuer, idxDigest.String()), sigstore.CosignSignPredicateType, false)
	for _, arch := range []string{"amd64", "arm64"} {
		sigIdx, err := VerifyImageSignature(ctx, refStr, idxDigest.String(), arch, nil, pol, PullOptions{Insecure: true})
		if err != nil {
			t.Fatalf("VerifyImageSignature(index signed, arch=%s): %v", arch, err)
		}
		if sigIdx.Arch != "" || sigIdx.SignedBy != wantID {
			t.Fatalf("index-level signature for %s = %+v, want empty Arch", arch, sigIdx)
		}
	}
}

func TestLockFileSignaturesAndPolicySatisfaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "images.lock")
	d1 := "sha256:" + strings.Repeat("1", 64)
	d2 := "sha256:" + strings.Repeat("2", 64)
	pAmd := "sha256:" + strings.Repeat("a", 64)
	pol1 := "sha256:" + strings.Repeat("f", 64)
	pol2 := "sha256:" + strings.Repeat("e", 64)

	// Platform-only signature satisfies amd64 only.
	entry, created, _, err := PinWithSignature(path, "ghcr.io/acme/dev:1", d1, "box", false, &LockSignature{
		Arch:           "amd64",
		PlatformDigest: pAmd,
		SignedBy:       "release@example.com",
		Policy:         pol1,
	})
	if err != nil || !created {
		t.Fatalf("PinWithSignature: entry=%+v created=%v err=%v", entry, created, err)
	}
	if !entry.SatisfiesPolicy("amd64", "release@example.com", pol1) {
		t.Fatal("expected amd64 platform signature to satisfy pol1 on amd64")
	}
	if entry.SatisfiesPolicy("arm64", "release@example.com", pol1) {
		t.Fatal("amd64-only signature must not satisfy arm64")
	}
	if entry.SatisfiesPolicy("amd64", "release@example.com", pol2) {
		t.Fatal("old policy hash must not satisfy changed policy pol2")
	}

	// Recording an index-level signature satisfies every arch.
	updated, err := RecordSignature(path, "ghcr.io/acme/dev:1", d1, LockSignature{
		SignedBy: "release@example.com",
		Policy:   pol2,
	})
	if err != nil {
		t.Fatalf("RecordSignature: %v", err)
	}
	if !updated.SatisfiesPolicy("arm64", "release@example.com", pol2) || !updated.SatisfiesPolicy("amd64", "release@example.com", pol2) {
		t.Fatalf("index signature should satisfy both arches: %+v", updated)
	}

	// --update without a new signature clears stale SignedBy, Policy and Platforms.
	moved, _, prev, err := Pin(path, "ghcr.io/acme/dev:1", d2, "box", true)
	if err != nil || prev != d1 {
		t.Fatalf("update Pin: moved=%+v prev=%q err=%v", moved, prev, err)
	}
	if moved.SignedBy != "" || moved.Policy != "" || len(moved.Platforms) != 0 {
		t.Fatalf("update Pin must clear stale signatures and platforms: %+v", moved)
	}
}

func TestRecordPlatformRejectsMismatchedDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "images.lock")
	dIdx := "sha256:" + strings.Repeat("1", 64)
	pGood := "sha256:" + strings.Repeat("a", 64)
	pEvil := "sha256:" + strings.Repeat("e", 64)
	rootGood := strings.Repeat("c", 64)

	if _, _, _, err := Pin(path, "ghcr.io/acme/dev:1", dIdx, "box", false); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	if err := RecordPlatform(path, "ghcr.io/acme/dev:1", dIdx, LockPlatform{
		Arch:     "amd64",
		Digest:   pGood,
		RootHash: rootGood,
		RootFrom: "box-1",
	}); err != nil {
		t.Fatalf("RecordPlatform(good): %v", err)
	}

	err := RecordPlatform(path, "ghcr.io/acme/dev:1", dIdx, LockPlatform{
		Arch:     "amd64",
		Digest:   pEvil,
		RootHash: rootGood,
		RootFrom: "box-2",
	})
	ie, ok := AsError(err)
	if !ok || ie.Code != CodeDigest {
		t.Fatalf("RecordPlatform(mismatched digest) err = %v, want %s", err, CodeDigest)
	}

	lf, err := LoadLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := lf.FindByDigest(pEvil); found {
		t.Fatalf("mismatched platform digest poisoned images.lock: %+v", lf)
	}
	entry, ok := lf.Find("ghcr.io/acme/dev:1")
	if !ok {
		t.Fatalf("missing lock entry: %+v", lf)
	}
	if p, ok := entry.Platform("amd64"); !ok || p.Digest != pGood {
		t.Fatalf("amd64 platform entry altered: %+v", entry)
	}
}
