package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/feed"
)

type feedKey struct {
	ecosystem string
	pkg       string
}

type feedEntry struct {
	id          string
	allVersions bool
	versions    map[string]struct{}
}

// FeedIndex holds an immutable, in-memory index of OSV malicious-package
// records (MAL-* IDs) for fast lookup during registry download checks
// (spec 7.11).
type FeedIndex struct {
	entries map[feedKey][]feedEntry
	count   int
}

var (
	builtinFeedOnce  sync.Once
	builtinFeedIndex *FeedIndex
	errBuiltinFeed   error
)

// BuiltinFeedIndex returns the immutable malicious-package index loaded from
// the embedded release copy in rules/feed/malicious.json.
func BuiltinFeedIndex() (*FeedIndex, error) {
	builtinFeedOnce.Do(func() {
		raw, err := rulesFS.ReadFile("rules/feed/malicious.json")
		if err != nil {
			errBuiltinFeed = fmt.Errorf("egress: read embedded malicious-package feed: %w", err)
			return
		}
		idx, err := LoadFeedIndex(raw)
		if err != nil {
			errBuiltinFeed = err
			return
		}
		builtinFeedIndex = idx
	})
	return builtinFeedIndex, errBuiltinFeed
}

// LoadFeedIndex decodes raw JSON or gzipped JSON feed bytes into a FeedIndex.
func LoadFeedIndex(raw []byte) (*FeedIndex, error) {
	doc, err := feed.ParseBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	return BuildFeedIndex(doc), nil
}

// BuildFeedIndex constructs a FeedIndex from a decoded FeedDocument.
func BuildFeedIndex(doc api.FeedDocument) *FeedIndex {
	m := make(map[feedKey][]feedEntry, len(doc.Records))
	count := 0
	for _, rec := range doc.Records {
		id := strings.TrimSpace(rec.ID)
		eco := feed.NormalizeEcosystem(rec.Ecosystem)
		pkg := feed.NormalizePackage(eco, rec.Package)
		if id == "" || eco == "" || pkg == "" {
			continue
		}
		if !rec.AllVersions && len(rec.Versions) == 0 {
			continue
		}
		fe := feedEntry{
			id:          id,
			allVersions: rec.AllVersions,
		}
		if len(rec.Versions) > 0 {
			fe.versions = make(map[string]struct{}, len(rec.Versions))
			for _, v := range rec.Versions {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				fe.versions[normalizeFeedVersion(eco, v)] = struct{}{}
			}
		}
		key := feedKey{ecosystem: eco, pkg: pkg}
		m[key] = append(m[key], fe)
		count++
	}
	return &FeedIndex{entries: m, count: count}
}

// Count returns the number of indexed malicious-package records.
func (f *FeedIndex) Count() int {
	if f == nil {
		return 0
	}
	return f.count
}

// Lookup reports whether (ecosystem, pkg, version) matches an OSV MAL-* record.
func (f *FeedIndex) Lookup(ecosystem, pkg, version string) (malID string, found bool) {
	if f == nil || len(f.entries) == 0 {
		return "", false
	}
	eco := feed.NormalizeEcosystem(ecosystem)
	normPkg := feed.NormalizePackage(eco, pkg)
	normVer := normalizeFeedVersion(eco, version)
	if eco == "" || normPkg == "" {
		return "", false
	}
	list := f.entries[feedKey{ecosystem: eco, pkg: normPkg}]
	for _, e := range list {
		if e.allVersions {
			return e.id, true
		}
		if normVer != "" {
			if _, ok := e.versions[normVer]; ok {
				return e.id, true
			}
		}
	}
	return "", false
}

func normalizeFeedVersion(ecosystem, version string) string {
	v := strings.TrimSpace(version)
	if ecosystem == "Go" {
		// OSV Go advisories sometimes omit the leading "v" used by proxy.golang.org.
		v = strings.TrimPrefix(v, "v")
	}
	return v
}

// doTrustedRegistryGET issues a GET strictly against rawBase's scheme and host
// using rt (verified TLS + SafeDialer), following up to 3 same-origin redirects.
func doTrustedRegistryGET(ctx context.Context, rt http.RoundTripper, rawBase, pathStr, rawPath, rawQuery string, hdr http.Header) (*http.Response, error) {
	base, err := url.Parse(rawBase)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("invalid registry base URL %q", rawBase)
	}
	cur := *base
	cur.Path = strings.TrimRight(base.Path, "/") + pathStr
	if rawPath != "" && rawPath != pathStr {
		cur.RawPath = strings.TrimRight(base.Path, "/") + rawPath
	}
	cur.RawQuery = rawQuery

	for range 4 {
		u := cur
		reqHdr := hdr.Clone()
		if reqHdr == nil {
			reqHdr = make(http.Header)
		}
		req := (&http.Request{
			Method:     http.MethodGet,
			URL:        &u,
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     reqHdr,
			Host:       u.Host,
		}).WithContext(ctx)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return nil, fmt.Errorf("registry GET %s: %w", u.Host, err)
		}
		if resp.StatusCode != http.StatusMovedPermanently &&
			resp.StatusCode != http.StatusFound &&
			resp.StatusCode != http.StatusSeeOther &&
			resp.StatusCode != http.StatusTemporaryRedirect &&
			resp.StatusCode != http.StatusPermanentRedirect {
			return resp, nil
		}
		loc := resp.Header.Get("Location")
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()
		if loc == "" {
			return nil, fmt.Errorf("registry redirect (%d) missing Location", resp.StatusCode)
		}
		nextURL, perr := u.Parse(loc)
		if perr != nil || !strings.EqualFold(nextURL.Scheme, base.Scheme) || !strings.EqualFold(nextURL.Host, base.Host) {
			return nil, fmt.Errorf("refusing cross-origin registry redirect to %q", loc)
		}
		cur = *nextURL
	}
	return nil, errors.New("too many registry redirects")
}
