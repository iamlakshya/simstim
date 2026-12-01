package image

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

type manifestLimitTransport struct {
	base     http.RoundTripper
	limit    int64
	ref      string
	blobCaps sync.Map // digest -> int64 byte cap (used for OCI image config blobs)
}

func (t *manifestLimitTransport) capBlob(digest string, limit int64) {
	if digest == "" || limit <= 0 {
		return
	}
	t.blobCaps.Store(digest, limit)
}

func (t *manifestLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("registry request: %w", err)
	}
	limit, kind, capped := t.requestLimit(req, resp)
	if !capped {
		return resp, nil
	}
	if resp.ContentLength > limit {
		_ = resp.Body.Close()
		return nil, badLayer(t.ref, fmt.Sprintf("%s is %d bytes, over the %d byte limit", kind, resp.ContentLength, limit), nil)
	}
	resp.Body = &manifestLimitReader{rc: resp.Body, limit: limit, ref: t.ref, kind: kind}
	return resp, nil
}

func (t *manifestLimitTransport) requestLimit(req *http.Request, resp *http.Response) (int64, string, bool) {
	if isManifestRequest(req, resp) {
		return t.limit, "manifest", true
	}
	if req != nil && req.URL != nil {
		if _, rest, ok := strings.Cut(req.URL.Path, "/blobs/"); ok && rest != "" {
			if v, ok := t.blobCaps.Load(rest); ok {
				if lim, ok := v.(int64); ok && lim > 0 {
					return lim, "image config", true
				}
			}
		}
	}
	if resp != nil {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "image.config") || strings.Contains(ct, "container.image") {
			return t.limit, "image config", true
		}
	}
	return 0, "", false
}

func isManifestRequest(req *http.Request, resp *http.Response) bool {
	if req != nil && req.URL != nil && strings.Contains(req.URL.Path, "/manifests/") {
		return true
	}
	if resp != nil {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "manifest") || strings.Contains(ct, "image.index") {
			return true
		}
	}
	return false
}

type manifestLimitReader struct {
	rc    io.ReadCloser
	read  int64
	limit int64
	ref   string
	kind  string
}

func (r *manifestLimitReader) Read(p []byte) (int, error) {
	if r.read > r.limit {
		return 0, badLayer(r.ref, fmt.Sprintf("%s exceeds %d bytes", r.kind, r.limit), nil)
	}
	remaining := r.limit - r.read
	if int64(len(p)) > remaining+1 {
		p = p[:remaining+1]
	}
	n, err := r.rc.Read(p)
	r.read += int64(n)
	if r.read > r.limit {
		return 0, badLayer(r.ref, fmt.Sprintf("%s exceeds %d bytes", r.kind, r.limit), nil)
	}
	if err != nil {
		return n, err //nolint:wrapcheck // preserves io.EOF for HTTP body readers
	}
	return n, nil
}

func (r *manifestLimitReader) Close() error {
	if err := r.rc.Close(); err != nil {
		return fmt.Errorf("close %s body: %w", r.kind, err)
	}
	return nil
}
