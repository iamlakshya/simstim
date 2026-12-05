package host

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"
)

// RunIdle runs `idle check --after D`, `idle setup D|never` or `idle status`.
func RunIdle(args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("usage: idle check --after <duration> | setup <duration|never> | status")
	}
	switch args[0] {
	case "check":
		after, err := parseIdleCheckArgs(args[1:])
		if err != nil {
			return "", err
		}
		if after <= 0 {
			return "idle stop is off", nil
		}
		return IdleCheck(after, time.Now())
	case "setup":
		if len(args) != 2 {
			return "", errors.New("usage: idle setup <duration|never>")
		}
		return IdleSetup(args[1])
	case "status":
		if len(args) != 1 {
			return "", errors.New("usage: idle status")
		}
		if d := idleAfter(); d > 0 {
			switch perm, detail := probePowerOffPermission(context.Background()); perm {
			case powerOffAllowed:
				return fmt.Sprintf("idle stop after %s; passwordless sudo: true", d), nil
			case powerOffRefused:
				return fmt.Sprintf("idle stop after %s; passwordless sudo: false", d), nil
			default:
				return fmt.Sprintf("idle stop after %s; passwordless sudo: unknown (%s)", d, detail), nil
			}
		}
		return "idle stop is off", nil
	}
	return "", fmt.Errorf("unknown idle command %q", args[0])
}

func parseIdleCheckArgs(args []string) (time.Duration, error) {
	fs := flag.NewFlagSet("idle check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		afterRaw string
		afterSet bool
	)
	fs.Func("after", "", func(v string) error {
		afterRaw = v
		afterSet = true
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return 0, fmt.Errorf("usage: idle check [--after <duration>]: %w", err)
	}
	if fs.NArg() > 0 {
		return 0, fmt.Errorf("usage: idle check [--after <duration>]: unexpected argument %q", fs.Arg(0))
	}
	if !afterSet {
		return idleAfter(), nil
	}
	d, err := time.ParseDuration(afterRaw)
	if err != nil {
		return 0, fmt.Errorf("read the idle time: %w", err)
	}
	return d, nil
}
