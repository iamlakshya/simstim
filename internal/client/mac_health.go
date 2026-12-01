package client

import (
	"strconv"
	"strings"
)

// parseMacPowerStatus parses the output of `pmset -g batt` and `pmset -g` to
// detect mac-on-battery and mac-sleep-on (isolation spec 14.11.1, 18.4).
func parseMacPowerStatus(battOut, pmsetOut string) (onBattery, sleepOn bool) {
	if strings.Contains(battOut, "Battery Power") {
		onBattery = true
	}
	var sleepDisabled, hasSleepDisabled bool
	var sleepMinutes int
	var hasSleep bool
	for _, line := range strings.Split(pmsetOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "SleepDisabled":
			hasSleepDisabled = true
			sleepDisabled = fields[1] == "1"
		case "sleep":
			if n, err := strconv.Atoi(fields[1]); err == nil {
				hasSleep = true
				sleepMinutes = n
			}
		}
	}
	if hasSleep && sleepMinutes > 0 && (!hasSleepDisabled || !sleepDisabled) {
		sleepOn = true
	}
	return onBattery, sleepOn
}
