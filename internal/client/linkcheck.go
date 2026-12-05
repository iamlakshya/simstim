package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// DefaultLinkSpeedBytes is the upload payload size timed by `host test --speed`
// (4 MiB of non-compressible bytes streamed to `cat >/dev/null`).
const DefaultLinkSpeedBytes int64 = 4 << 20

const (
	defaultPingSampleTimeout = 3 * time.Second
	defaultPingInterval      = 50 * time.Millisecond
	linkUploadTimeout        = 60 * time.Second
)

// PingSampleOptions configures bridge round-trip sampling in SampleRoundTrips.
type PingSampleOptions struct {
	Count         int
	Interval      time.Duration
	SampleTimeout time.Duration
	// MaxDuration caps the overall wall-clock time spent sampling. When
	// exceeded while ctx is still live, SampleRoundTrips stops sending further
	// pings and returns the samples collected so far rather than failing with
	// context.DeadlineExceeded.
	MaxDuration time.Duration
}

// LinkSamples summarises bridge ping round-trip samples and loss.
type LinkSamples struct {
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	Lost     int     `json:"lost"`
	LossPct  float64 `json:"loss_percent"`
	MinMS    int64   `json:"min_ms"`
	MedianMS int64   `json:"median_ms"`
	P95MS    int64   `json:"p95_ms"`
	MaxMS    int64   `json:"max_ms"`
	JitterMS int64   `json:"jitter_ms"`
}

// LinkSpeed records a timed upload over the host's transport.
type LinkSpeed struct {
	Bytes      int64   `json:"bytes"`
	DurationMS int64   `json:"duration_ms"`
	Mbps       float64 `json:"mbps"`
	MiBPerSec  float64 `json:"mib_per_sec"`
}

// LinkVerdict summarises link health with an optional actionable Try hint.
type LinkVerdict struct {
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Try     string `json:"try,omitempty"`
}

// LinkReport is the structured result of `host test` (additive over the v1
// contract `{v, host, connect_ms, round_trip_ms}`).
type LinkReport struct {
	Host        string       `json:"host"`
	ConnectMS   int64        `json:"connect_ms"`
	RoundTripMS int64        `json:"round_trip_ms"`
	Path        *LinkPath    `json:"path,omitempty"`
	Samples     *LinkSamples `json:"samples,omitempty"`
	Upload      *LinkSpeed   `json:"upload,omitempty"`
	Verdict     LinkVerdict  `json:"verdict"`
}

// SampleRoundTrips runs up to opts.Count bridge pings through ping, counting
// per-sample timeouts or a dropped bridge as loss, stopping gracefully with
// collected samples when opts.MaxDuration expires, and stopping immediately on
// parent context cancellation.
func SampleRoundTrips(ctx context.Context, ping func(context.Context) (time.Duration, error), opts PingSampleOptions) (LinkSamples, error) {
	count, sampleTimeout, interval := normalizeSampleOpts(opts)
	var deadline time.Time
	if opts.MaxDuration > 0 {
		deadline = time.Now().Add(opts.MaxDuration)
	}

	rtts := make([]time.Duration, 0, count)
	attempted := 0
	closedEarly := false
	for i := range count {
		step, err := samplePingStep(ctx, ping, sampleTimeout, deadline, attempted)
		if err != nil {
			return LinkSamples{}, err
		}
		if step.counted {
			attempted++
		}
		if step.ok {
			rtts = append(rtts, step.rt)
		}
		if step.closed {
			closedEarly = true
		}
		if step.stop {
			break
		}
		if i+1 < count {
			done, err := waitBetweenPings(ctx, interval, deadline)
			if err != nil {
				return LinkSamples{}, err
			}
			if done {
				break
			}
		}
	}
	sent := max(attempted, 1)
	if closedEarly {
		sent = count
	}
	return ComputeLinkSamples(sent, rtts), nil
}

type pingStepResult struct {
	rt      time.Duration
	ok      bool
	counted bool
	stop    bool
	closed  bool
}

func samplePingStep(ctx context.Context, ping func(context.Context) (time.Duration, error), sampleTimeout time.Duration, deadline time.Time, priorAttempts int) (pingStepResult, error) {
	if err := ctx.Err(); err != nil {
		return pingStepResult{stop: true}, err
	}
	stepTimeout, trimmed, expired := nextSampleTimeout(sampleTimeout, deadline)
	if expired {
		return pingStepResult{stop: true}, nil
	}
	rt, perr := runOnePing(ctx, ping, stepTimeout)
	if perr == nil {
		return pingStepResult{rt: rt, ok: true, counted: true}, nil
	}
	if ctx.Err() != nil {
		return pingStepResult{stop: true}, ctx.Err()
	}
	if errors.Is(perr, ErrClosed) {
		return pingStepResult{counted: true, stop: true, closed: true}, nil
	}
	if trimmed && priorAttempts > 0 {
		return pingStepResult{stop: true}, nil
	}
	stop := !deadline.IsZero() && !time.Now().Before(deadline)
	return pingStepResult{counted: true, stop: stop}, nil
}

func waitBetweenPings(ctx context.Context, interval time.Duration, deadline time.Time) (stop bool, err error) {
	if interval <= 0 {
		return false, nil
	}
	if !deadline.IsZero() && time.Until(deadline) <= interval {
		return true, nil
	}
	return false, sleepContext(ctx, interval)
}

func normalizeSampleOpts(opts PingSampleOptions) (count int, sampleTimeout, interval time.Duration) {
	count = opts.Count
	if count <= 0 {
		count = 1
	}
	sampleTimeout = opts.SampleTimeout
	if sampleTimeout <= 0 {
		sampleTimeout = defaultPingSampleTimeout
	}
	interval = max(opts.Interval, 0)
	return count, sampleTimeout, interval
}

func nextSampleTimeout(sampleTimeout time.Duration, deadline time.Time) (timeout time.Duration, trimmed, expired bool) {
	if deadline.IsZero() {
		return sampleTimeout, false, false
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return 0, false, true
	}
	if rem < sampleTimeout {
		return rem, true, false
	}
	return sampleTimeout, false, false
}

func runOnePing(ctx context.Context, ping func(context.Context) (time.Duration, error), timeout time.Duration) (time.Duration, error) {
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return ping(sctx)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ComputeLinkSamples calculates min, median, 95th percentile, max, tail jitter
// and loss percentage from sent ping count and successful round-trip durations.
func ComputeLinkSamples(sent int, rtts []time.Duration) LinkSamples {
	if sent < len(rtts) {
		sent = len(rtts)
	}
	lost := sent - len(rtts)
	var lossPct float64
	if sent > 0 {
		lossPct = roundOneDecimal(float64(lost) * 100 / float64(sent))
	}
	out := LinkSamples{
		Sent:     sent,
		Received: len(rtts),
		Lost:     lost,
		LossPct:  lossPct,
	}
	if len(rtts) == 0 {
		return out
	}
	sorted := slices.Clone(rtts)
	slices.Sort(sorted)
	n := len(sorted)
	var med time.Duration
	if n%2 == 1 {
		med = sorted[n/2]
	} else {
		med = (sorted[n/2-1] + sorted[n/2]) / 2
	}
	p95Idx := int(math.Ceil(0.95*float64(n))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= n {
		p95Idx = n - 1
	}
	out.MinMS = sorted[0].Milliseconds()
	out.MedianMS = med.Milliseconds()
	out.P95MS = sorted[p95Idx].Milliseconds()
	out.MaxMS = sorted[n-1].Milliseconds()
	if out.P95MS > out.MedianMS {
		out.JitterMS = out.P95MS - out.MedianMS
	}
	return out
}

// MeasureUploadSpeed streams size non-compressible bytes to `cat >/dev/null`
// over t and returns the measured upload throughput.
func MeasureUploadSpeed(ctx context.Context, t Transport, size int64) (LinkSpeed, error) {
	if size <= 0 {
		size = DefaultLinkSpeedBytes
	}
	uctx, cancel := context.WithTimeout(ctx, linkUploadTimeout)
	defer cancel()
	start := time.Now()
	if _, err := t.Run(uctx, "cat >/dev/null", newNonCompressibleReader(size)); err != nil {
		if ctx.Err() != nil {
			return LinkSpeed{}, ctx.Err()
		}
		hint := t.ReachHint()
		if hint == "" {
			target := "<host>"
			if s, ok := t.(*SSH); ok && ValidHostName(s.Host.Name) {
				target = ShellQuote(s.Host.Name)
			}
			hint = brand.Name + " host test " + target
		}
		return LinkSpeed{}, &UserError{
			Msg:  fmt.Sprintf("upload speed test failed: %v", err),
			Hint: hint,
			Code: "speed_test_failed",
		}
	}
	dur := max(time.Since(start), time.Millisecond)
	secs := dur.Seconds()
	mbps := roundOneDecimal((float64(size) * 8) / secs / 1e6)
	mib := roundOneDecimal(float64(size) / (1 << 20) / secs)
	return LinkSpeed{
		Bytes:      size,
		DurationMS: dur.Milliseconds(),
		Mbps:       mbps,
		MiBPerSec:  mib,
	}, nil
}

// nonCompressibleReader produces deterministic pseudo-random bytes so SSH
// compression cannot inflate upload speed readings.
type nonCompressibleReader struct {
	rem   int64
	state uint64
}

func newNonCompressibleReader(n int64) io.Reader {
	return &nonCompressibleReader{rem: n, state: 0x9e3779b97f4a7c15}
}

func (r *nonCompressibleReader) Read(p []byte) (int, error) {
	if r.rem <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.rem {
		n = int(r.rem)
	}
	s := r.state
	var chunk [8]byte
	for i := 0; i < n; {
		s ^= s >> 12
		s ^= s << 25
		s ^= s >> 27
		binary.LittleEndian.PutUint64(chunk[:], s*0x2545f4914f6cdd1d)
		i += copy(p[i:n], chunk[:])
	}
	r.state = s
	r.rem -= int64(n)
	return n, nil
}

// EvaluateLinkVerdict distils path, round-trip samples and optional upload
// speed into a single verdict with a concrete Try hint when something is wrong.
func EvaluateLinkVerdict(hostName string, path LinkPath, samples LinkSamples, speed *LinkSpeed) LinkVerdict {
	if samples.Lost > 0 {
		return verdictForLoss(hostName, path, samples)
	}
	if path.Tailscale != nil && path.Tailscale.Mode == "relayed" {
		status := "warn"
		if samples.MedianMS >= 150 {
			status = "poor"
		}
		summary := "relayed"
		if path.Tailscale.Relay != "" {
			summary = "relayed via " + path.Tailscale.Relay
		}
		return LinkVerdict{
			Status:  status,
			Summary: summary,
			Try:     "check that UDP is open so Tailscale can connect directly",
		}
	}
	if samples.MedianMS >= 150 {
		return verdictForHighLatency(path, samples.MedianMS)
	}
	if hasHighJitter(samples) {
		return LinkVerdict{
			Status:  "warn",
			Summary: fmt.Sprintf("uneven link (median %dms, p95 %dms, max %dms)", samples.MedianMS, samples.P95MS, samples.MaxMS),
			Try:     "typing spikes usually point to Wi-Fi, a busy VPN or queuing; try wired ethernet or run with --debug=net",
		}
	}
	if speed != nil && speed.Mbps < 5.0 {
		return LinkVerdict{
			Status:  "warn",
			Summary: fmt.Sprintf("slow upload (%.1f Mbps)", speed.Mbps),
			Try:     "large seeds, file copies and image transfers will be slow; check your uplink or VPN",
		}
	}
	if samples.MedianMS >= 80 {
		return LinkVerdict{
			Status:  "warn",
			Summary: fmt.Sprintf("noticeable latency (%dms median)", samples.MedianMS),
			Try:     "typing may feel slightly delayed; check your VPN or use a closer host",
		}
	}
	return LinkVerdict{Status: "good", Summary: "steady link"}
}

func verdictForLoss(hostName string, path LinkPath, s LinkSamples) LinkVerdict {
	unit := "pings"
	if s.Sent == 1 {
		unit = "ping"
	}
	summary := fmt.Sprintf("%d of %d %s timed out (%.1f%% loss)", s.Lost, s.Sent, unit, s.LossPct)
	reconnect := brand.Name + " host test " + ShellQuote(hostName) + " --reconnect"
	switch {
	case path.Tailscale != nil && path.Tailscale.Mode == "relayed":
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "check that UDP is open so Tailscale can connect directly, or run " + reconnect,
		}
	case path.Kind == RouteJump || path.Kind == RouteProxyCommand:
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "check the jump host or proxy tunnel and your network, or run " + reconnect,
		}
	default:
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "check your Wi-Fi, VPN or firewall, or run " + reconnect,
		}
	}
}

func verdictForHighLatency(path LinkPath, medianMS int64) LinkVerdict {
	summary := fmt.Sprintf("high round trip (%dms median)", medianMS)
	switch path.Kind {
	case RouteJump:
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "the ProxyJump chain adds round trips; use a closer jump host or direct access if you can",
		}
	case RouteProxyCommand:
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "the proxy tunnel adds latency; check the tunnel region or try a direct route",
		}
	default:
		return LinkVerdict{
			Status:  "poor",
			Summary: summary,
			Try:     "choose a closer host, or check your VPN route",
		}
	}
}

func hasHighJitter(s LinkSamples) bool {
	if s.Received < 3 {
		return false
	}
	if s.JitterMS >= 40 {
		return true
	}
	if s.MedianMS > 0 && s.P95MS >= 2*s.MedianMS && s.P95MS >= 50 {
		return true
	}
	return s.MaxMS >= s.MedianMS+100
}

// DefaultPingInterval returns the spacing used between bridge ping samples.
func DefaultPingInterval() time.Duration { return defaultPingInterval }

func roundOneDecimal(v float64) float64 {
	return math.Round(v*10) / 10
}
