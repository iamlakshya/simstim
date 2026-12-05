package image

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
	"github.com/iamlakshya/simstim/internal/supply/sigstoretest"
)

func TestVerifyImageSignaturePropagatesRegistryFetchErrors(t *testing.T) {
	ctx := context.Background()
	auth := sigstoretest.NewAuthority(t)
	pol := sigstore.ImagePolicy{
		Identity:    "release@example.com",
		Issuer:      "https://accounts.google.com",
		TrustedRoot: auth.TrustedRootPath,
	}

	t.Run("platform resolution 500 is not reported as unsigned", func(t *testing.T) {
		dHex := strings.Repeat("a", 64)
		digest := "sha256:" + dHex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v2/":
				w.WriteHeader(http.StatusOK)
			case strings.Contains(r.URL.Path, "/referrers/"):
				w.WriteHeader(http.StatusNotFound)
			case strings.HasSuffix(r.URL.Path, "/manifests/sha256-"+dHex):
				w.WriteHeader(http.StatusNotFound)
			case strings.HasSuffix(r.URL.Path, "/manifests/sha256-"+dHex+".sig"):
				w.WriteHeader(http.StatusNotFound)
			case strings.HasSuffix(r.URL.Path, "/manifests/"+digest):
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		host := strings.TrimPrefix(srv.URL, "http://")

		_, err := VerifyImageSignature(ctx, host+"/acme/app:v1", digest, "amd64", nil, pol, PullOptions{Insecure: true})
		if err == nil {
			t.Fatal("expected error when platform manifest fetch returns HTTP 500")
		}
		if ie, ok := AsError(err); ok && ie.Code == CodeSignature && strings.Contains(ie.Message, "has no signature") {
			t.Fatalf("HTTP 500 during platform resolution was misreported as unsigned: %v", err)
		}
	})

	t.Run("referrer bundle fetch 500 is not reported as unsigned", func(t *testing.T) {
		reg := newSigTestRegistry(t, false, 0)
		dRef := pushSimpleSingleImage(t, reg.host, "acme/ref500:v1")
		reg.pushReferrerBundle(t, "acme/ref500", dRef, auth.SignBundleV03(t, pol.Identity, pol.Issuer, dRef), sigstore.CosignSignPredicateType, false)

		refDigest := reg.referrers["acme/ref500@"+dRef][0].Digest.String()
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/manifests/"+refDigest) {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			reg.srv.Config.Handler.ServeHTTP(w, r)
		}))
		t.Cleanup(proxy.Close)
		host := strings.TrimPrefix(proxy.URL, "http://")

		_, err := VerifyImageSignature(ctx, host+"/acme/ref500:v1", dRef, "amd64", nil, pol, PullOptions{Insecure: true})
		if err == nil {
			t.Fatal("expected error when referrer bundle manifest returns HTTP 500")
		}
		if ie, ok := AsError(err); ok && ie.Code == CodeSignature && strings.Contains(ie.Message, "has no signature") {
			t.Fatalf("HTTP 500 fetching referrer bundle was misreported as unsigned: %v", err)
		}
	})

	t.Run("legacy signature blob 500 is not reported as unsigned", func(t *testing.T) {
		reg := newSigTestRegistry(t, false, 0)
		dRef := pushSimpleSingleImage(t, reg.host, "acme/leg500:v1")
		legacySig := auth.SignLegacy(t, pol.Identity, pol.Issuer, reg.host+"/acme/leg500", dRef)
		reg.pushLegacySig(t, "acme/leg500", dRef, legacySig)

		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/blobs/") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			reg.srv.Config.Handler.ServeHTTP(w, r)
		}))
		t.Cleanup(proxy.Close)
		host := strings.TrimPrefix(proxy.URL, "http://")

		_, err := VerifyImageSignature(ctx, host+"/acme/leg500:v1", dRef, "amd64", nil, pol, PullOptions{Insecure: true})
		if err == nil {
			t.Fatal("expected error when legacy signature blob returns HTTP 500")
		}
		if ie, ok := AsError(err); ok && ie.Code == CodeSignature && strings.Contains(ie.Message, "has no signature") {
			t.Fatalf("HTTP 500 fetching legacy signature blob was misreported as unsigned: %v", err)
		}
	})
}
