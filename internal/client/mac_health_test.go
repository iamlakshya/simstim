package client

import "testing"

func TestParseMacPowerStatus(t *testing.T) {
	battOnBattery := "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1) 72%; discharging; 4:10 remaining\n"
	battOnAC := "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1) 100%; charged; 0:00 remaining\n"
	pmsetSleepOn := "System-wide power settings:\nCurrently in use:\n sleep                10 (sleep prevented by powerd)\n SleepDisabled        0\n"
	pmsetSleepDisabled := "System-wide power settings:\nCurrently in use:\n sleep                10\n SleepDisabled        1\n"
	pmsetSleepZero := "System-wide power settings:\nCurrently in use:\n sleep                0\n"

	if batt, sleep := parseMacPowerStatus(battOnBattery, pmsetSleepOn); !batt || !sleep {
		t.Errorf("battery+sleep = (%v, %v), want (true, true)", batt, sleep)
	}
	if batt, sleep := parseMacPowerStatus(battOnAC, pmsetSleepDisabled); batt || sleep {
		t.Errorf("AC+SleepDisabled = (%v, %v), want (false, false)", batt, sleep)
	}
	if batt, sleep := parseMacPowerStatus(battOnAC, pmsetSleepZero); batt || sleep {
		t.Errorf("AC+sleep=0 = (%v, %v), want (false, false)", batt, sleep)
	}
}
