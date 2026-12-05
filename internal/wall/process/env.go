package process

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

func appendEnvArgs(args []string, spec Spec, guestRun, guestHome, llJSON string) []string {
	guestPATH := spec.GuestPATH
	if guestPATH == "" {
		guestPATH = "/usr/local/bin:/usr/bin:/bin"
	}
	args = append(args,
		"--clearenv",
		"--setenv", "HOME", guestHome,
		"--setenv", "USER", "agent",
		"--setenv", "LOGNAME", "agent",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "PATH", guestPATH,
		"--setenv", brand.Env("GUEST_RUN_DIR"), guestRun,
		"--setenv", brand.Env("GUEST_ISOLATED_PIDNS"), "1",
		"--setenv", LandlockEnvVar(), llJSON,
	)
	for _, kv := range spec.ExtraEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			args = append(args, "--setenv", k, v)
		}
	}
	return args
}
