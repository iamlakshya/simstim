package host

import (
	"testing"
	"time"
)

func TestMemTrackerStepMatchesHolderOnOOMKillTick(t *testing.T) {
	var tr MemTracker
	const limit = 1 << 30 // 1 GiB

	// First tick: above memAlone (96%) starts a warning episode.
	res1 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit * 96 / 100,
	}, false, time.Time{})
	if !res1.Warned || !res1.Mark {
		t.Fatalf("tick 1 = %+v, want Warned=true Mark=true", res1)
	}
	origUsage := res1.Usage

	// Attach while warning is not yet shown, then trigger an OOM kill tick
	// with lower pinned memory (50%): like Holder.checkMemory, an OOM kill tick
	// must NOT mutate shown, attach, mark, or usage.
	tr.NoteAttach(false)
	res2 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit / 2,
		Kills:  1,
	}, true, time.Now().Add(time.Second))
	if res2.ChildOOM {
		t.Fatalf("tick 2 claimed ChildOOM immediately, want delayed claim on next tick: %+v", res2)
	}
	if !tr.w.shown.IsZero() || !tr.w.attach.IsZero() {
		t.Fatalf("OOM kill tick mutated shown=%v or attach=%v", tr.w.shown, tr.w.attach)
	}
	if res2.Usage != origUsage {
		t.Fatalf("OOM kill tick overwrote usage = %q, want %q", res2.Usage, origUsage)
	}
	if !res2.Mark {
		t.Fatalf("OOM kill tick cleared mark prematurely: %+v", res2)
	}

	// Next tick claims the noted child OOM kill and clears the warning mark.
	res3 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit / 2,
		Kills:  1,
	}, true, time.Time{})
	if !res3.ChildOOM || res3.Mark {
		t.Fatalf("tick 3 = %+v, want ChildOOM=true Mark=false", res3)
	}
}
