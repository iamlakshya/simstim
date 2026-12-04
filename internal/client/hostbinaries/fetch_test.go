package hostbinaries

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return signer, `release namespaces="file" ` + pub
}

func fakeRelease(t *testing.T, version string, tamper bool) *httptest.Server {
	t.Helper()
	signer, line := newSigner(t)
	old := trusted
	trusted = line
	t.Cleanup(func() { trusted = old })
	return serveRelease(t, version, tamper, signer)
}

func serveRelease(t *testing.T, version string, tamper bool, signer ssh.Signer) *httptest.Server {
	t.Helper()
	var bundle bytes.Buffer
	zw := gzip.NewWriter(&bundle)
	tw := tar.NewWriter(zw)
	for name, body := range map[string]string{"host-linux-amd64": "HOST", "vt-linux-amd64": "VT"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	sum := sha256.Sum256(bundle.Bytes())
	sums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), BundleName(version))
	sigObj, err := sshsig.Sign(strings.NewReader(sums), signer, sshsig.HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	sig := sshsig.Armor(sigObj)
	if tamper {
		sums = strings.Replace(sums, "  ", "  x", 1)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "checksums.txt":
			_, _ = w.Write([]byte(sums))
		case "checksums.txt.sig":
			_, _ = w.Write(sig)
		case BundleName(version):
			_, _ = w.Write(bundle.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// resetFetched swaps defaultStore for an empty Store for the duration of t.
func resetFetched(t *testing.T) {
	t.Helper()
	saved := defaultStore
	defaultStore = NewStore(embed.FS{})
	t.Cleanup(func() {
		defaultStore = saved
	})
}

func TestFetchVerifiesAndCaches(t *testing.T) {
	resetFetched(t)
	srv := fakeRelease(t, "9.9.9", false)
	cache := t.TempDir()
	if err := Fetch(context.Background(), "9.9.9", srv.URL, cache); err != nil {
		t.Fatal(err)
	}
	if b, ok := For("linux", "amd64"); !ok || string(b) != "HOST" {
		t.Fatalf("helper = %q, %v", b, ok)
	}
	if b, ok := VT("linux", "amd64"); !ok || string(b) != "VT" {
		t.Fatalf("vt = %q, %v", b, ok)
	}
	if Version() == "" || len(Platforms()) != 1 {
		t.Errorf("version %q, platforms %v", Version(), Platforms())
	}
	// A second client reads the cache, with no network.
	resetFetched(t)
	srv.Close()
	if err := Fetch(context.Background(), "9.9.9", srv.URL, cache); err != nil {
		t.Fatalf("from the cache: %v", err)
	}
}

func TestFetchRefusesAChangedRelease(t *testing.T) {
	resetFetched(t)
	srv := fakeRelease(t, "9.9.9", true)
	err := Fetch(context.Background(), "9.9.9", srv.URL, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err = %v, want a signature error", err)
	}
	if _, ok := For("linux", "amd64"); ok {
		t.Error("a helper from a bad release was kept")
	}
}

// While a rotation lists two keys, a release signed by either key installs
// its helpers, and one signed by a third key does not.
func TestFetchAcceptsAnyListedKey(t *testing.T) {
	oldKey, oldLine := newSigner(t)
	newKey, newLine := newSigner(t)
	otherKey, _ := newSigner(t)
	saved := trusted
	trusted = oldLine + "\n" + newLine
	t.Cleanup(func() { trusted = saved })
	for _, c := range []struct {
		name string
		key  ssh.Signer
		pass bool
	}{{"old", oldKey, true}, {"new", newKey, true}, {"other", otherKey, false}} {
		resetFetched(t)
		srv := serveRelease(t, "9.9.9", false, c.key)
		err := Fetch(context.Background(), "9.9.9", srv.URL, t.TempDir())
		if c.pass && err != nil {
			t.Errorf("signed by %s: %v", c.name, err)
		}
		if !c.pass && (err == nil || !strings.Contains(err.Error(), "signature")) {
			t.Errorf("signed by %s, which is not listed: err = %v, want a signature error", c.name, err)
		}
	}
}

func TestFetchRejectsPartialOrVTOnlyCacheAndDoesNotBlockReaders(t *testing.T) {
	resetFetched(t)
	cache := t.TempDir()
	dir := filepath.Join(cache, "helpers", "1.2.3")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Partial cache holding only vt-linux-amd64 without .complete must NOT satisfy Fetch.
	if err := os.WriteFile(filepath.Join(dir, "vt-linux-amd64"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if LoadCached(context.Background(), "1.2.3", cache) {
		t.Fatal("LoadCached accepted partial VT-only cache")
	}
	started := make(chan struct{})
	releaseReq := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseReq) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-releaseReq
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	fetchCtx, cancelFetch := context.WithCancel(context.Background())
	var fetchErr error
	fetchDone := make(chan struct{})
	go func() {
		defer close(fetchDone)
		fetchErr = Fetch(fetchCtx, "1.2.3", srv.URL, cache)
	}()
	// LIFO cleanup order: cancel fetch, unblock handler, join goroutine, then close server.
	t.Cleanup(func() {
		cancelFetch()
		release()
		<-fetchDone
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Fetch accepted partial VT-only cache instead of downloading")
	}
	// Concurrent readers must NOT block while Fetch is performing network I/O.
	readDone := make(chan struct{})
	go func() {
		_ = Embedded()
		_ = Platforms()
		_, _ = For("linux", "amd64")
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("readers blocked on store lock while Fetch was downloading")
	}
	release()
	<-fetchDone
	if fetchErr == nil {
		t.Fatal("Fetch succeeded despite HTTP 500")
	}
}

func TestFetchContextCancellationWhileQueued(t *testing.T) {
	store := NewStore(embed.FS{})
	started := make(chan struct{})
	releaseReq := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseReq) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-releaseReq
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		_ = store.Fetch(firstCtx, "1.2.3", srv.URL, t.TempDir())
	}()
	// LIFO cleanup order: cancel first fetch, unblock handler, join goroutine, then close server.
	t.Cleanup(func() {
		cancelFirst()
		release()
		<-firstDone
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first Fetch did not start")
	}

	// 1. Already-cancelled context returns immediately without waiting for the gate.
	cancelledCtx, cancel1 := context.WithCancel(context.Background())
	cancel1()
	if err := store.Fetch(cancelledCtx, "1.2.3", srv.URL, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("queued Fetch with cancelled ctx = %v, want context.Canceled", err)
	}

	// 2. Context cancelled while blocked waiting on the gate unblocks promptly.
	waitCtx, cancel2 := context.WithCancel(context.Background())
	var queuedErr error
	queuedDone := make(chan struct{})
	go func() {
		defer close(queuedDone)
		queuedErr = store.Fetch(waitCtx, "1.2.3", srv.URL, t.TempDir())
	}()
	t.Cleanup(func() {
		cancel2()
		<-queuedDone
	})
	time.Sleep(25 * time.Millisecond)
	cancel2()
	select {
	case <-queuedDone:
		if !errors.Is(queuedErr, context.Canceled) {
			t.Fatalf("mid-wait cancelled Fetch = %v, want context.Canceled", queuedErr)
		}
	case <-time.After(time.Second):
		t.Fatal("queued Fetch ignored context cancellation while waiting for active download")
	}

	release()
	<-firstDone
}

func TestUntarAndHTTPGetAndReadDirEnforceBounds(t *testing.T) {
	oldCap := maxHelperBytes
	oldExpanded := maxTotalExpandedBytes
	maxHelperBytes = 1024
	maxTotalExpandedBytes = 2048
	t.Cleanup(func() {
		maxHelperBytes = oldCap
		maxTotalExpandedBytes = oldExpanded
	})

	makeTar := func(entries []struct {
		name, body string
		kind       byte
	}) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, e := range entries {
			kind := e.kind
			if kind == 0 {
				kind = tar.TypeReg
			}
			if err := tw.WriteHeader(&tar.Header{
				Name: e.name, Mode: 0o600, Size: int64(len(e.body)), Typeflag: kind,
			}); err != nil {
				t.Fatal(err)
			}
			if len(e.body) > 0 {
				if _, err := tw.Write([]byte(e.body)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// 1. Oversized helper binary in tar must fail rather than silently truncating.
	oversizedTar := makeTar([]struct {
		name, body string
		kind       byte
	}{
		{name: "host-linux-amd64", body: strings.Repeat("A", int(maxHelperBytes)+17)},
	})
	if _, err := untar(context.Background(), oversizedTar); err == nil {
		t.Fatal("untar silently accepted oversized helper entry")
	}

	// 2. VT-only tar bundle with zero host helpers must fail.
	vtOnlyTar := makeTar([]struct {
		name, body string
		kind       byte
	}{
		{name: "vt-linux-amd64", body: "VT"},
	})
	if _, err := untar(context.Background(), vtOnlyTar); err == nil {
		t.Fatal("untar accepted bundle with no host helper")
	}

	// 3. Too many tar entries must fail.
	many := make([]struct {
		name, body string
		kind       byte
	}, 0, maxTarEntries+2)
	for i := range maxTarEntries + 2 {
		many = append(many, struct {
			name, body string
			kind       byte
		}{name: fmt.Sprintf("extra-%d", i), body: "x"})
	}
	if _, err := untar(context.Background(), makeTar(many)); err == nil {
		t.Fatal("untar accepted archive exceeding entry limit")
	}

	// 4. Non-TypeReg entry (tar.TypeCont) whose size exceeds maxTotalExpandedBytes must fail.
	nonRegOversized := makeTar([]struct {
		name, body string
		kind       byte
	}{
		{name: "padding", body: strings.Repeat("P", int(maxTotalExpandedBytes)+64), kind: tar.TypeCont},
		{name: "host-linux-amd64", body: "HOST", kind: tar.TypeReg},
	})
	if _, err := untar(context.Background(), nonRegOversized); !errors.Is(err, errExpandedLimit) {
		t.Fatalf("untar oversized TypeCont entry = %v, want errExpandedLimit", err)
	}

	// 5. Cancelled context stops untar with context.Canceled.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	goodTar := makeTar([]struct {
		name, body string
		kind       byte
	}{{name: "host-linux-amd64", body: "HOST"}})
	if _, err := untar(cctx, goodTar); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled untar = %v, want context.Canceled", err)
	}

	// 6. httpGet must fail on payloads exceeding limit rather than truncating.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("X"), 2048))
	}))
	t.Cleanup(srv.Close)
	if _, err := httpGet(context.Background(), srv.URL, 1024); err == nil {
		t.Fatal("httpGet silently truncated oversized response")
	}

	// 7. readDir must reject cached files exceeding maxHelperBytes.
	cacheDir := t.TempDir()
	bigData := bytes.Repeat([]byte("B"), int(maxHelperBytes)+5)
	if err := cacheHelpers(cacheDir, map[string][]byte{"host-linux-amd64": bigData}); err != nil {
		t.Fatalf("cacheHelpers: %v", err)
	}
	if _, err := readDir(context.Background(), cacheDir); err == nil {
		t.Fatal("readDir loaded oversized cached helper")
	}
}
