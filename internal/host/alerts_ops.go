package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

const alertsConfigLockWait = 5 * time.Second

func lockAlertsConfig() (func(), error) {
	return lockFileWait(
		paths.AlertsConfig()+".lock",
		alertsConfigLockWait,
		UserError("busy", "another alerts config change is already running", "Wait a moment, then try again."),
	)
}

// alertsRequest answers the bridge's alerts.* requests.
func alertsRequest(ctx context.Context, op string, args json.RawMessage) (any, error) {
	switch op {
	case api.OpAlertsGet:
		return AlertsGet(), nil
	case api.OpAlertsSet:
		var a api.AlertsSetArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, UserError("bad_request", "the alerts config did not arrive whole", "Try again.")
		}
		return AlertsSet(a) //nolint:contextcheck // alerts.Update/Save enforce bounded internal lock timeouts
	case api.OpAlertsTest:
		var a api.AlertsTestArgs
		if len(bytes.TrimSpace(args)) > 0 {
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, UserError("bad_request", "the "+op+" request is not valid JSON", "Update the client.")
			}
		}
		return AlertsTestContext(ctx, a)
	case api.OpAlertsLog:
		var a api.AlertsLogArgs
		if len(bytes.TrimSpace(args)) > 0 {
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, UserError("bad_request", "the "+op+" request is not valid JSON", "Update the client.")
			}
		}
		return AlertsLog(a) //nolint:contextcheck // DeliveryLog.Tail uses bounded internal lock timeout
	case api.OpAlertsOff:
		return AlertsOff() //nolint:contextcheck // lockAlertsConfig enforces a bounded lock timeout
	}
	return nil, UserError("unknown_op", "unknown request "+op, "Update the host helper.")
}

// AlertsGet describes this host's alerts file, with its secrets hidden.
func AlertsGet() api.AlertsInfo {
	path := paths.AlertsConfig()
	info := api.AlertsInfo{Path: homeRel(path, "")}
	c, exists, err := alerts.Read(path)
	info.Exists = exists
	if err == nil && exists {
		r := alerts.Redact(alerts.WithDefaults(c))
		info.Config = &r
		_, err = alerts.Load(path)
	}
	if err != nil {
		info.Error, info.Hint = errorParts(err)
	}
	return info
}

// AlertsSet writes this host's alerts file: the whole of it, or with Add,
// new destinations and settings over the file's under an exclusive lock.
func AlertsSet(a api.AlertsSetArgs) (api.AlertsInfo, error) {
	path := paths.AlertsConfig()
	if a.Add {
		var readFailed bool
		err := alerts.Update(path, func(old api.AlertsConfig, exists bool, readErr error) (api.AlertsConfig, error) {
			if readErr != nil {
				readFailed = true
				return api.AlertsConfig{}, readErr
			}
			if exists {
				return alerts.Merge(old, a.Config), nil
			}
			return a.Config, nil
		})
		if err != nil {
			if readFailed {
				msg, _ := errorParts(err)
				return api.AlertsInfo{}, UserError("alerts", "cannot add to the alerts file: "+msg, "Write it whole, without --add, or fix "+homeRel(path, "")+".")
			}
			return api.AlertsInfo{}, alertsError(err)
		}
		return AlertsGet(), nil
	}
	if err := alerts.Save(path, a.Config); err != nil {
		return api.AlertsInfo{}, alertsError(err)
	}
	return AlertsGet(), nil
}

// AlertsTest sends a test event to every destination at once, and reports
// what each did. It ignores the delay and the limits.
func AlertsTest(a api.AlertsTestArgs) ([]api.AlertResult, error) {
	return AlertsTestContext(context.Background(), a)
}

// AlertsTestContext is AlertsTest bounded by ctx. When the login shell
// environment cannot be read it falls back to os.Environ() and appends a
// login-env result reporting the fallback explicitly.
func AlertsTestContext(ctx context.Context, a api.AlertsTestArgs) ([]api.AlertResult, error) {
	home, _ := os.UserHomeDir()
	ev, err := alerts.TestEvent(a.Event, home)
	if err != nil {
		return nil, alertsError(err)
	}
	// Commands get the login environment, as they do in a session.
	env, loginErr := LoginEnvContext(ctx, 5*time.Second)
	if loginErr != nil {
		env = os.Environ()
	}
	res, err := alerts.SendNow(alerts.Options{Env: env, Dir: home}, ev) //nolint:contextcheck // alerts.SendNow enforces per-destination timeouts internally
	if err != nil {
		return nil, alertsError(err)
	}
	if loginErr != nil {
		res = append(res, api.AlertResult{
			Type:   "login-env",
			Target: LoginShell(),
			OK:     false,
			Error:  fmt.Sprintf("could not read login shell environment (%v); ran with process environment", loginErr),
		})
	}
	return res, nil
}

// AlertsLog returns the newest lines of the delivery log, oldest first.
func AlertsLog(a api.AlertsLogArgs) ([]api.AlertLogEntry, error) {
	n := a.Lines
	if n <= 0 {
		n = 20
	}
	l := &alerts.DeliveryLog{Path: paths.AlertsLog(), Lock: paths.AlertsRate()}
	out, err := l.Tail(min(n, 1000))
	if err != nil {
		return nil, fmt.Errorf("read the alerts log: %w", err)
	}
	if out == nil {
		out = []api.AlertLogEntry{}
	}
	return out, nil
}

// AlertsOff removes this host's alerts file, which turns alerts off.
func AlertsOff() (map[string]bool, error) {
	unlock, err := lockAlertsConfig()
	if err != nil {
		return nil, err
	}
	defer unlock()
	err = os.Remove(paths.AlertsConfig())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return map[string]bool{"removed": false}, nil
	case err != nil:
		return nil, fmt.Errorf("remove the alerts file: %w", err)
	}
	return map[string]bool{"removed": true}, nil
}

// alertsError turns an alerts error into one the client shows with its hint.
func alertsError(err error) error {
	msg, hint := errorParts(err)
	if hint == "" {
		hint = "Check " + homeRel(paths.AlertsConfig(), "") + " and try again."
	}
	return UserError("alerts", msg, hint)
}

func errorParts(err error) (msg, hint string) {
	var e *alerts.Error
	if errors.As(err, &e) {
		return e.Msg, e.Hint
	}
	return err.Error(), ""
}
