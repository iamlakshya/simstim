package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// AlertsInfo describes a host's alerts file, with its secrets hidden.
type AlertsInfo = api.AlertsInfo

// AlertsConfig is a host's alerts file: which events to send, and where.
type AlertsConfig = api.AlertsConfig

// AlertDestination is one place a host sends events.
type AlertDestination = api.AlertDestination

// AlertResult is what one destination did with a test event.
type AlertResult = api.AlertResult

// AlertLogEntry is one line of a host's alert delivery log.
type AlertLogEntry = api.AlertLogEntry

func (c *Conn) helperOldAlertsError() error {
	return &UserError{
		Msg:  fmt.Sprintf("the %s on %s is too old for alerts", brand.HostBinary, c.Host.Name),
		Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
		Code: "helper_old",
	}
}

// needAlerts fails, saying what to do, when the host's helper predates alerts.
func (c *Conn) needAlerts() error {
	if c.HasFeature("alerts") {
		return nil
	}
	return c.helperOldAlertsError()
}

// callAlerts makes one alerts request, after checking the helper has them.
func (c *Conn) callAlerts(ctx context.Context, op string, args, out any) error {
	if err := c.needAlerts(); err != nil {
		return err
	}
	err := c.Call(ctx, op, args, out)
	var ue *UserError
	if errors.As(err, &ue) && (ue.Code == "unknown_op" || strings.HasPrefix(ue.Msg, "unknown request")) {
		return c.helperOldAlertsError()
	}
	return err
}

// Alerts describes the host's alerts file.
func (c *Conn) Alerts(ctx context.Context) (AlertsInfo, error) {
	var r AlertsInfo
	err := c.callAlerts(ctx, api.OpAlertsGet, nil, &r)
	return r, err
}

// SetAlerts writes the host's alerts file: the whole file, or with add, new
// destinations and the settings cfg sets, over what the file has.
func (c *Conn) SetAlerts(ctx context.Context, cfg AlertsConfig, add bool) (AlertsInfo, error) {
	if err := CheckAlertGrant(c.effectiveHost(), cfg, false); err != nil {
		return AlertsInfo{}, err
	}
	var r AlertsInfo
	err := c.callAlerts(ctx, api.OpAlertsSet, api.AlertsSetArgs{Config: cfg, Add: add}, &r)
	return r, err
}

// TestAlerts sends a test event to every destination now, and reports what
// each did. event is "test" or another kind, such as "needs_input".
func (c *Conn) TestAlerts(ctx context.Context, event string) ([]AlertResult, error) {
	var r []AlertResult
	err := c.callAlerts(ctx, api.OpAlertsTest, api.AlertsTestArgs{Event: event}, &r)
	return r, err
}

// AlertsLog returns the newest n lines of the host's delivery log.
func (c *Conn) AlertsLog(ctx context.Context, n int) ([]AlertLogEntry, error) {
	var r []AlertLogEntry
	err := c.callAlerts(ctx, api.OpAlertsLog, api.AlertsLogArgs{Lines: n}, &r)
	return r, err
}

// AlertsOff removes the host's alerts file. removed is false if it had none.
func (c *Conn) AlertsOff(ctx context.Context) (removed bool, err error) {
	var r api.AlertsOffResult
	err = c.callAlerts(ctx, api.OpAlertsOff, nil, &r)
	return r.Removed, err
}
