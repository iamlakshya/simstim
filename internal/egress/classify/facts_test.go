package classify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestStep3FactsRDAPAndPopularity(t *testing.T) {
	t.Parallel()

	var rdapHits atomic.Int32
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rdapHits.Add(1)
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "newdomain.example":
			_, _ = fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":"%s"}]}`, now.Add(-10*24*time.Hour).Format(time.RFC3339))
		case "olddomain.example":
			_, _ = fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":"%s"}]}`, now.Add(-400*24*time.Hour).Format(time.RFC3339))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// RDAP off by default: zero HTTP calls.
	fcOff, err := NewFactsCollector(FactsOptions{
		RDAPEnabled: false,
		RDAPBaseURL: srv.URL,
		RDAPClient:  srv.Client(),
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFactsCollector(off): %v", err)
	}
	infoNew, _ := NormaliseHost("sub.newdomain.example")
	fOff := fcOff.Collect(context.Background(), infoNew)
	if fOff.DomainAge != "" || rdapHits.Load() != 0 {
		t.Fatalf("RDAP must not run when disabled: facts=%+v hits=%d", fOff, rdapHits.Load())
	}

	// Popularity file + RDAP on with 24h caching.
	popPath := filepath.Join(t.TempDir(), "tranco.csv")
	if err := os.WriteFile(popPath, []byte("1,github.com\n50000,olddomain.example\n500000,tail.example\n"), 0o600); err != nil {
		t.Fatalf("write popularity: %v", err)
	}
	fcOn, err := NewFactsCollector(FactsOptions{
		RDAPEnabled: true,
		RDAPBaseURL: srv.URL,
		RDAPClient:  srv.Client(),
		Popularity:  popPath,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFactsCollector(on): %v", err)
	}
	fNew := fcOn.Collect(context.Background(), infoNew)
	if fNew.DomainAge != DomainAgeNew || fNew.Popularity != "unranked" || fNew.AlreadyReached {
		t.Fatalf("unexpected facts for newdomain: %+v", fNew)
	}
	// Second lookup must hit cache.
	_ = fcOn.Collect(context.Background(), infoNew)
	if rdapHits.Load() != 1 {
		t.Fatalf("RDAP hits = %d, want 1 (cached 24h)", rdapHits.Load())
	}

	infoOld, _ := NormaliseHost("api.olddomain.example")
	fcOn.MarkReached("api.olddomain.example")
	fOld := fcOn.Collect(context.Background(), infoOld)
	if fOld.DomainAge != DomainAgeEstablished || fOld.Popularity != "top100k" || !fOld.AlreadyReached {
		t.Fatalf("unexpected facts for olddomain: %+v", fOld)
	}

	infoMiss, _ := NormaliseHost("missing.example")
	fMiss := fcOn.Collect(context.Background(), infoMiss)
	if fMiss.DomainAge != DomainAgeUnknown {
		t.Fatalf("missing RDAP age = %q, want %q", fMiss.DomainAge, DomainAgeUnknown)
	}
}

func TestRDAPSafetyLazyCollectAndCacheBound(t *testing.T) {
	t.Parallel()

	// CheckRDAPRedirect rejects non-HTTPS downgrades and >= maxRDAPRedirects hops.
	httpReq, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest", nil)
	if err := CheckRDAPRedirect(httpReq, nil); err == nil {
		t.Fatal("CheckRDAPRedirect accepted http:// downgrade")
	}
	httpsReq, _ := http.NewRequest(http.MethodGet, "https://rdap.verisign.com/com/v1/domain/example.com", nil)
	if err := CheckRDAPRedirect(httpsReq, []*http.Request{httpsReq, httpsReq}); err != nil {
		t.Fatalf("CheckRDAPRedirect rejected valid 2nd HTTPS hop: %v", err)
	}
	if err := CheckRDAPRedirect(httpsReq, []*http.Request{httpsReq, httpsReq, httpsReq}); err == nil {
		t.Fatal("CheckRDAPRedirect accepted >= maxRDAPRedirects hops")
	}

	var rdapHits atomic.Int32
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rdapHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = io.WriteString(w, `{"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}]}`)
	}))
	defer rdapSrv.Close()

	// 1. judge = "none" with rdap = true must NOT hit RDAP.
	tTrue := true
	fcNone, err := NewFactsCollector(FactsOptions{RDAPEnabled: true, RDAPBaseURL: rdapSrv.URL, RDAPClient: rdapSrv.Client()})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	clNone, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, RDAP: &tTrue},
		Facts:  fcNone,
	})
	if err != nil {
		t.Fatalf("New clNone: %v", err)
	}
	defer clNone.Close()
	resNone := clNone.Classify(context.Background(), Input{Host: "unknown-none.example.com", Port: 443})
	if resNone.Decision != DecisionUnsure || rdapHits.Load() != 0 {
		t.Fatalf("judge=none hit RDAP %d times (res=%+v), want 0", rdapHits.Load(), resNone)
	}

	// 2. Rate-limited or paused classifier with rdap = true must NOT hit RDAP.
	fcModel, err := NewFactsCollector(FactsOptions{RDAPEnabled: true, RDAPBaseURL: rdapSrv.URL, RDAPClient: rdapSrv.Client()})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	clModel, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeModel, Rate: 1, RDAP: &tTrue},
		Facts:  fcModel,
		Judge: fakeJudge{fn: func(context.Context, JudgeRequest) (JudgeAnswer, error) {
			return JudgeAnswer{Decision: DecisionDeny, Reason: "no"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New clModel: %v", err)
	}
	defer clModel.Close()
	_ = clModel.Classify(context.Background(), Input{Host: "first-rdap.example.com", Port: 443})
	if rdapHits.Load() != 1 {
		t.Fatalf("first judge call RDAP hits = %d, want 1", rdapHits.Load())
	}
	// Second call hits rate limit -> must NOT trigger RDAP.
	resRate := clModel.Classify(context.Background(), Input{Host: "second-rate.example.com", Port: 443})
	if resRate.Rule != "classify:rate_limit" || rdapHits.Load() != 1 {
		t.Fatalf("rate-limited call hit RDAP: hits=%d res=%+v", rdapHits.Load(), resRate)
	}
	// Trigger pause -> must NOT trigger RDAP.
	for i := range 5 {
		clModel.RecordRefusal(fmt.Sprintf("refused%d.example.com", i))
	}
	resPaused := clModel.Classify(context.Background(), Input{Host: "third-paused.example.com", Port: 443})
	if resPaused.Decision != DecisionDeny || resPaused.Rule != "classify:paused" || rdapHits.Load() != 1 {
		t.Fatalf("paused call hit RDAP: hits=%d res=%+v", rdapHits.Load(), resPaused)
	}

	// 3. rdapCache stays strictly bounded at maxRDAPCacheEntries.
	baseNow := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	fcBound, err := NewFactsCollector(FactsOptions{Now: func() time.Time { return baseNow }})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	fcBound.mu.Lock()
	for i := range maxRDAPCacheEntries + 50 {
		fcBound.storeRDAPCacheLocked(fmt.Sprintf("d%d.example", i), DomainAgeEstablished, baseNow.Add(time.Duration(i)*time.Second))
	}
	gotSize := len(fcBound.rdapCache)
	fcBound.mu.Unlock()
	if gotSize > maxRDAPCacheEntries {
		t.Fatalf("rdapCache size = %d, exceeds cap %d", gotSize, maxRDAPCacheEntries)
	}
}

func TestLoadPopularityFileRejectsSymlinkAndBoundsSize(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.csv")
	if err := os.WriteFile(realPath, []byte("1,example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.csv")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := loadPopularityFile(linkPath); err == nil {
		t.Fatal("loadPopularityFile accepted symlink, want rejection")
	}

	// Byte limit and entry cap must both be enforced on regular files.
	bigPath := filepath.Join(dir, "many.csv")
	var sb strings.Builder
	for i := 1; i <= 50; i++ {
		fmt.Fprintf(&sb, "%d,host%d.example\n", i, i)
	}
	if err := os.WriteFile(bigPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPopularityFileWithLimit(bigPath, 64, 100); err == nil {
		t.Fatal("loadPopularityFileWithLimit accepted file exceeding byte limit")
	}
	ranks, err := loadPopularityFileWithLimit(bigPath, 4096, 10)
	if err != nil {
		t.Fatalf("loadPopularityFileWithLimit entry cap: %v", err)
	}
	if len(ranks) != 10 {
		t.Fatalf("ranks len = %d, want 10 (capped)", len(ranks))
	}
}
