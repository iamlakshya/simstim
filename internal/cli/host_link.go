package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const (
	minHostTestSamples = 1
	maxHostTestSamples = 500
)

// Test seams for `host test`.
var (
	hostLinkPathFunc     = client.ResolveLinkPath
	hostPingInterval     = client.DefaultPingInterval()
	hostSampleTimeout    time.Duration
	hostSampleBudgetFunc = sampleBudget
	hostRoundTripFunc    = func(c *client.Conn, ctx context.Context) (time.Duration, error) { return c.RoundTrip(ctx) }
	hostLinkSpeedBytes   = client.DefaultLinkSpeedBytes
	hostMeasureSpeedFunc = client.MeasureUploadSpeed
)

func hostTestCmd() *cobra.Command {
	var asJSON, reconnect, speed bool
	var samples int
	cmd := &cobra.Command{
		Use:   "test <host>",
		Short: "Check that a host answers, and how fast",
		Long: "Checks that a host answers, prints its connect and round-trip times, names\n" +
			"the SSH path (direct, ProxyJump chain, ProxyCommand such as IAP or SSM, or\n" +
			"Tailscale direct vs relayed when `tailscale` is installed) and prints a verdict.\n" +
			"With --samples, sends multiple bridge pings and reports the median, 95th\n" +
			"percentile, maximum and loss. With --speed, times an upload over the transport.\n" +
			"With --reconnect, closes the shared SSH connection first and tests a new one.",
		Example: "  " + brand.Name + " host test my-vps\n" +
			"  " + brand.Name + " host test my-vps --samples 50\n" +
			"  " + brand.Name + " host test my-vps --samples 50 --speed\n" +
			"  " + brand.Name + " host test my-vps --reconnect\n" +
			"  " + brand.Name + " host test my-vps --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if samples < minHostTestSamples || samples > maxHostTestSamples {
				target := "<host>"
				if client.ValidHostName(args[0]) {
					target = client.ShellQuote(args[0])
				}
				return &client.UserError{
					Msg:  fmt.Sprintf("--samples must be between %d and %d, not %d", minHostTestSamples, maxHostTestSamples, samples),
					Hint: fmt.Sprintf("%s host test %s --samples 50", brand.Name, target),
					Code: "bad_value",
					Kind: client.KindUsage,
				}
			}
			showSamples := cmd.Flags().Changed("samples") || samples > 1
			return runHostTest(cmd, args[0], reconnect, samples, showSamples, speed, asJSON)
		},
	}
	addJSON(cmd, &asJSON)
	cmd.Flags().BoolVar(&reconnect, "reconnect", false, "close the shared SSH connection first, then test a new one")
	cmd.Flags().IntVar(&samples, "samples", 1, "number of bridge ping samples to measure (1 to 500)")
	cmd.Flags().BoolVar(&speed, "speed", false, "time an upload over the host transport")
	return cmd
}

func runHostTest(cmd *cobra.Command, hostArg string, reconnect bool, sampleCount int, showSamples, speed, asJSON bool) error {
	ctx := cmd.Context()
	h, err := storeOf(cmd).FindHost(hostArg)
	if err != nil {
		return err
	}
	if reconnect {
		client.NewSSH(ctx, h, false).ExitMaster(ctx)
	}

	start := time.Now()
	dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := client.Dial(dctx, h, true)
	dcancel()
	if err != nil {
		return err
	}
	defer conn.Close()
	connect := time.Since(start)

	samples, err := client.SampleRoundTrips(ctx, func(sctx context.Context) (time.Duration, error) {
		return hostRoundTripFunc(conn, sctx)
	}, client.PingSampleOptions{
		Count:         sampleCount,
		Interval:      hostPingInterval,
		SampleTimeout: hostSampleTimeout,
		MaxDuration:   hostSampleBudgetFunc(sampleCount),
	})
	if err != nil {
		return err
	}

	// Inspect the path after traffic has flowed so Tailscale's active peer
	// status reflects direct vs relayed accurately.
	path := hostLinkPathFunc(ctx, h)

	if samples.Received == 0 {
		v := client.EvaluateLinkVerdict(h.Name, path, samples, nil)
		msg := fmt.Sprintf("%s did not answer any of %d pings", h.Name, samples.Sent)
		if samples.Sent == 1 {
			msg = h.Name + " did not answer the ping"
		}
		return &client.UserError{
			Msg:  msg,
			Hint: v.Try,
			Code: "link_timeout",
		}
	}

	var upload *client.LinkSpeed
	if speed {
		u, uerr := measureHostUpload(ctx, h)
		if uerr != nil {
			return uerr
		}
		upload = &u
	}

	verdict := client.EvaluateLinkVerdict(h.Name, path, samples, upload)
	rep := client.LinkReport{
		Host:        h.Name,
		ConnectMS:   connect.Milliseconds(),
		RoundTripMS: samples.MedianMS,
		Verdict:     verdict,
	}
	if path.Kind != "" {
		p := path
		rep.Path = &p
	}
	if showSamples {
		s := samples
		rep.Samples = &s
	}
	if upload != nil {
		rep.Upload = upload
	}

	if asJSON {
		return printJSONCmd(cmd, mapHostTestResult(rep))
	}
	return printHostTestReport(ioOf(cmd).Out, rep, connect)
}

func sampleBudget(count int) time.Duration {
	budget := time.Duration(count)*time.Second + 30*time.Second
	if budget < 30*time.Second {
		return 30 * time.Second
	}
	return budget
}

func measureHostUpload(ctx context.Context, h client.Host) (client.LinkSpeed, error) {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	t, err := client.HostTransport(tctx, h, false)
	cancel()
	if err != nil {
		return client.LinkSpeed{}, err
	}
	return hostMeasureSpeedFunc(ctx, t, hostLinkSpeedBytes)
}

func printHostTestReport(w io.Writer, rep client.LinkReport, connect time.Duration) error {
	ew := &errWriter{w: w}
	fmt.Fprintf(ew, "%s answers: connect %s, round trip %s\n", rep.Host, formatMS(connect.Round(time.Millisecond).Milliseconds()), formatMS(rep.RoundTripMS))
	if rep.Path != nil && rep.Path.Summary != "" {
		fmt.Fprintf(ew, "Path: %s\n", rep.Path.Summary)
	}
	if rep.Samples != nil {
		s := rep.Samples
		unit := "pings"
		if s.Sent == 1 {
			unit = "ping"
		}
		fmt.Fprintf(ew, "Samples (%d %s): median %dms, p95 %dms, max %dms, loss %s\n",
			s.Sent, unit, s.MedianMS, s.P95MS, s.MaxMS, formatLossPercent(s.LossPct))
	}
	if rep.Upload != nil {
		u := rep.Upload
		fmt.Fprintf(ew, "Upload: %.1f MiB in %s (%.1f Mbps, %.1f MiB/s)\n",
			float64(u.Bytes)/(1<<20),
			formatMS(u.DurationMS),
			u.Mbps, u.MiBPerSec)
	}
	if rep.Verdict.Try != "" {
		try := strings.TrimSuffix(rep.Verdict.Try, ".")
		fmt.Fprintf(ew, "Verdict: %s. Try: %s.\n", rep.Verdict.Summary, try)
	} else {
		fmt.Fprintf(ew, "Verdict: %s.\n", rep.Verdict.Summary)
	}
	return ew.err
}

func formatMS(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return (time.Duration(ms) * time.Millisecond).String()
}

func formatLossPercent(pct float64) string {
	if pct == 0 {
		return "0%"
	}
	return fmt.Sprintf("%.1f%%", pct)
}
