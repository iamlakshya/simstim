package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// InstanceInfo is the JSON payload returned by Firecracker's GET / endpoint.
type InstanceInfo struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	VMMVersion string `json:"vmm_version"`
	AppName    string `json:"app_name"`
}

// Client speaks Firecracker's HTTP-over-Unix-socket API directly using Go's
// stdlib net/http (docs/research/reuse.md: firecracker-go-sdk is archived).
// Transport is carried as an option so both the MMIO firecracker driver (P6.2)
// and the PCI nitro driver (P6.4) share the same client.
type Client struct {
	Socket    string
	Transport Transport
	HTTP      *http.Client
}

// NewClient constructs a Firecracker API client targeting sockPath.
func NewClient(sockPath string, transport Transport) *Client {
	if transport == "" {
		transport = TransportMMIO
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	return &Client{
		Socket:    sockPath,
		Transport: transport,
		HTTP: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
	}
}

// GetInstanceInfo queries GET / on the Firecracker API socket.
func (c *Client) GetInstanceInfo(ctx context.Context) (InstanceInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("build firecracker GET /: %w", err)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("firecracker GET /: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("read firecracker GET /: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return InstanceInfo{}, fmt.Errorf("firecracker GET / returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var info InstanceInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return InstanceInfo{}, fmt.Errorf("decode firecracker instance info: %w", err)
	}
	return info, nil
}

// SendCtrlAltDel sends PUT /actions {"action_type":"SendCtrlAltDel"} to request
// a graceful guest shutdown on x86_64.
func (c *Client) SendCtrlAltDel(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPut, "/actions", map[string]string{"action_type": "SendCtrlAltDel"}, 5*time.Second)
}

func (c *Client) doJSON(ctx context.Context, method, endpoint string, payload any, timeout time.Duration) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode firecracker %s %s: %w", method, endpoint, err)
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, method, "http://localhost"+endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build firecracker %s %s: %w", method, endpoint, err)
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.httpClientWithTimeout(timeout)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("firecracker %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *Client) httpClientWithTimeout(timeout time.Duration) *http.Client {
	base := c.httpClient()
	if base.Timeout >= timeout {
		return base
	}
	cp := *base
	cp.Timeout = timeout
	return &cp
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return NewClient(c.Socket, c.Transport).HTTP
}
