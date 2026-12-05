package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// PlaceHooks supplies the side-effect callbacks for Place (so CLI and tests
// share the exact same placement, wake, reservation and retry loop).
type PlaceHooks struct {
	FetchFacts      func(ctx context.Context, hosts []Host, deadline time.Duration) map[string]FactsResult
	FetchFresh      func(ctx context.Context, h Host, deadline time.Duration) FactsResult
	ConfirmPaidWake func(h Host) (bool, error)
	Wake            func(ctx context.Context, h Host) error
	Start           func(ctx context.Context, c Candidate) (*Session, error)
	OnWarning       func(msg string)
}

// PlaceOutcome is returned by Place on success.
type PlaceOutcome struct {
	Chosen        Candidate
	Session       *Session
	ReservationID string
	Attempts      int
	Ranked        []Candidate
	Rejected      []Candidate
}

type placeState struct {
	pool         []Host
	excluded     []Candidate
	fetched      map[string]FactsResult
	freshFn      func(context.Context, Host, time.Duration) FactsResult
	tried        map[string]bool
	triedReason  map[string]string
	triedMeta    map[string]Candidate
	warned       map[string]bool
	lastRejected []Candidate
}

// Place runs the complete `new auto` placement flow: pool selection, parallel
// facts fan-out, locked filter+rank+reserve, optional wake with post-wake
// re-filter, and up to MaxAutoPlaceAttempts retries on no_room (spec 14.10.5).
func Place(ctx context.Context, hosts []Host, req PlaceRequest, hooks PlaceHooks) (PlaceOutcome, error) {
	if req.Store != nil {
		ctx = WithStore(ctx, req.Store)
	} else {
		req.Store = explicitStoreFromContext(ctx)
	}
	if len(hosts) == 0 {
		return PlaceOutcome{}, &UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " host add <name>",
			Code: "no_hosts",
		}
	}
	pool, excluded := SelectPool(hosts, req)
	if len(pool) == 0 {
		return PlaceOutcome{}, noPoolHostError(req.Need, excluded, req.Settings, req.AllowWake)
	}

	st := newPlaceState(ctx, pool, excluded, req, hooks)
	for attempt := 1; attempt <= MaxAutoPlaceAttempts; attempt++ {
		out, retry, err := runPlaceAttempt(ctx, attempt, st, req, hooks)
		if !retry {
			return out, err
		}
	}
	return PlaceOutcome{Rejected: st.lastRejected}, noPoolHostError(req.Need, st.lastRejected, req.Settings, req.AllowWake)
}

func newPlaceState(ctx context.Context, pool []Host, excluded []Candidate, req PlaceRequest, hooks PlaceHooks) *placeState {
	fetchFn := hooks.FetchFacts
	if fetchFn == nil {
		fetchFn = FetchFacts
	}
	freshFn := hooks.FetchFresh
	if freshFn == nil {
		freshFn = FetchHostFactsFresh
	}
	tried := make(map[string]bool, len(req.Exclude))
	for k, v := range req.Exclude {
		tried[k] = v
	}
	triedReason := make(map[string]string, len(req.ExcludeReason))
	for k, v := range req.ExcludeReason {
		triedReason[k] = v
	}
	return &placeState{
		pool:         pool,
		excluded:     excluded,
		fetched:      fetchFn(ctx, pool, DefaultFactsDeadline),
		freshFn:      freshFn,
		tried:        tried,
		triedReason:  triedReason,
		triedMeta:    map[string]Candidate{},
		warned:       map[string]bool{},
		lastRejected: excluded,
	}
}

func runPlaceAttempt(ctx context.Context, attempt int, st *placeState, req PlaceRequest, hooks PlaceHooks) (out PlaceOutcome, retry bool, err error) {
	pick, err := pickAndReserveCandidate(ctx, st, req, hooks)
	if len(pick.rejected) > 0 {
		st.lastRejected = pick.rejected
	}
	if err != nil {
		return PlaceOutcome{Rejected: st.lastRejected}, false, err
	}
	chosen, reservation := pick.chosen, pick.reservation

	if chosen.Wake != WakeClassAwake {
		wokeCand, wokeRes, wakeRej, keepTrying, werr := wakeCandidateAndReserve(ctx, chosen, req, hooks, st.freshFn, st.fetched)
		if werr != nil {
			return PlaceOutcome{Ranked: pick.ranked, Rejected: st.lastRejected}, false, werr
		}
		if !keepTrying {
			st.tried[chosen.Host.Name] = true
			if wakeRej.Reason != "" {
				st.triedReason[chosen.Host.Name] = wakeRej.Reason
				st.triedMeta[chosen.Host.Name] = wakeRej
				st.lastRejected = append(append([]Candidate(nil), st.lastRejected...), wakeRej)
			}
			return PlaceOutcome{}, true, nil
		}
		chosen, reservation = wokeCand, wokeRes
	}

	if hooks.Start == nil {
		return PlaceOutcome{
			Chosen:        chosen,
			ReservationID: reservation.ID,
			Attempts:      attempt,
			Ranked:        pick.ranked,
			Rejected:      st.lastRejected,
		}, false, nil
	}
	sess, serr := hooks.Start(ctx, chosen)
	if serr == nil {
		return PlaceOutcome{
			Chosen:        chosen,
			Session:       sess,
			ReservationID: reservation.ID,
			Attempts:      attempt,
			Ranked:        pick.ranked,
			Rejected:      st.lastRejected,
		}, false, nil
	}
	retry, cancelErr := recordStartFailure(ctx, chosen, reservation.ID, serr, st.fetched, st.tried, st.triedReason)
	if cancelErr != nil {
		return PlaceOutcome{Chosen: chosen, Attempts: attempt, Ranked: pick.ranked, Rejected: st.lastRejected}, false, errors.Join(serr, cancelErr)
	}
	if retry {
		st.lastRejected = append(append([]Candidate(nil), st.lastRejected...), Candidate{
			Host:    chosen.Host,
			Facts:   chosen.Facts,
			Wake:    chosen.Wake,
			Verdict: "skipped",
			Reason:  st.triedReason[chosen.Host.Name],
		})
		return PlaceOutcome{}, true, nil
	}
	return PlaceOutcome{Chosen: chosen, Attempts: attempt, Ranked: pick.ranked, Rejected: st.lastRejected}, false, serr
}

type pickResult struct {
	chosen      Candidate
	reservation Placement
	ranked      []Candidate
	rejected    []Candidate
}

// pickAndReserveCandidate atomically evaluates Filter+Rank against
// placements.json and reserves an awake winner under the same lock so
// concurrent processes see each other's placements (isolation spec 14.10.5).
func pickAndReserveCandidate(ctx context.Context, st *placeState, req PlaceRequest, hooks PlaceHooks) (pickResult, error) {
	var res pickResult
	var pickErr error
	attemptReq := req
	attemptReq.Exclude = st.tried
	attemptReq.ExcludeReason = st.triedReason

	err := storeFromContext(ctx).withPlacementsLocked(ctx, func(entries []Placement, now time.Time) ([]Placement, bool, error) {
		attemptReq.Now = now
		passed, rej := Filter(BuildCandidates(st.pool, st.fetched), req.Need, attemptReq, entries)
		for i := range rej {
			if prev, ok := st.triedMeta[rej[i].Host.Name]; ok && rej[i].RejectCode == "" {
				rej[i].RejectCode = prev.RejectCode
				if !rej[i].EffectiveRoomKnown && prev.EffectiveRoomKnown {
					rej[i].EffectiveRoom = prev.EffectiveRoom
					rej[i].EffectiveRoomKnown = true
				}
			}
		}
		res.rejected = append(append([]Candidate(nil), st.excluded...), rej...)
		emitDriftWarnings(rej, st.warned, hooks.OnWarning)
		res.ranked = Rank(passed, req.Settings, req.Need, entries, now)
		if len(res.ranked) == 0 {
			pickErr = noPoolHostError(req.Need, res.rejected, req.Settings, req.AllowWake)
			return entries, false, nil
		}
		res.chosen = res.ranked[0]
		if res.chosen.Wake != WakeClassAwake {
			return entries, false, nil
		}
		mem := res.chosen.Need.Memory
		if mem <= 0 {
			mem = req.Need.Memory
		}
		res.reservation = Placement{
			ID:     newPlacementID(),
			Host:   res.chosen.Host.Name,
			Memory: max(mem, 0),
			At:     now.UTC(),
		}
		return append(entries, res.reservation), true, nil
	})
	if err != nil {
		return pickResult{}, err
	}
	return res, pickErr
}

func emitDriftWarnings(rejected []Candidate, warned map[string]bool, onWarning func(string)) {
	for _, r := range rejected {
		if r.Warning != "" && !warned[r.Host.Name] {
			warned[r.Host.Name] = true
			if onWarning != nil {
				onWarning(r.Warning)
			}
		}
	}
}

func wakeCandidateAndReserve(
	ctx context.Context,
	chosen Candidate,
	req PlaceRequest,
	hooks PlaceHooks,
	freshFn func(context.Context, Host, time.Duration) FactsResult,
	fetched map[string]FactsResult,
) (Candidate, Placement, Candidate, bool, error) {
	if err := authorizeAndWake(ctx, chosen, req, hooks); err != nil {
		return Candidate{}, Placement{}, Candidate{}, false, err
	}
	fr := freshFn(ctx, chosen.Host, 15*time.Second)
	fetched[chosen.Host.Name] = fr

	var wokeCand Candidate
	var wokeRes Placement
	var wakeRej Candidate
	var accepted bool

	err := storeFromContext(ctx).withPlacementsLocked(ctx, func(entries []Placement, now time.Time) ([]Placement, bool, error) {
		checkReq := req
		checkReq.Now = now
		rebuilt := BuildCandidates([]Host{chosen.Host}, map[string]FactsResult{chosen.Host.Name: fr})
		passed, rej := Filter(rebuilt, req.Need, checkReq, entries)
		if len(passed) == 0 {
			if len(rej) > 0 {
				wakeRej = rej[0]
			} else {
				wakeRej = Candidate{Host: chosen.Host, Verdict: "skipped", Reason: "unavailable after wake"}
			}
			return entries, false, nil
		}
		wokeCand = passed[0]
		wokeCand.Verdict = "chosen"
		wokeCand.Reason = chosen.Reason
		mem := wokeCand.Need.Memory
		if mem <= 0 {
			mem = req.Need.Memory
		}
		wokeRes = Placement{
			ID:     newPlacementID(),
			Host:   wokeCand.Host.Name,
			Memory: max(mem, 0),
			At:     now.UTC(),
		}
		accepted = true
		return append(entries, wokeRes), true, nil
	})
	if err != nil {
		return Candidate{}, Placement{}, Candidate{}, false, err
	}
	if !accepted {
		return Candidate{}, Placement{}, wakeRej, false, nil
	}
	return wokeCand, wokeRes, Candidate{}, true, nil
}

func recordStartFailure(
	ctx context.Context,
	chosen Candidate,
	reservationID string,
	serr error,
	fetched map[string]FactsResult,
	tried map[string]bool,
	triedReason map[string]string,
) (bool, error) {
	if err := CancelPlacement(context.WithoutCancel(ctx), reservationID); err != nil {
		return false, fmt.Errorf("cancel placement reservation: %w", err)
	}
	if !IsRetryablePlacementErr(serr) {
		return false, nil
	}
	if fresh, ok := ParseNoRoomFacts(serr); ok {
		fetched[chosen.Host.Name] = FactsResult{
			Host:  chosen.Host,
			Facts: &fresh,
			RTT:   chosen.RTT,
			Awake: true,
		}
		UpdateCachedFacts(context.WithoutCancel(ctx), chosen.Host.Name, fresh, chosen.RTT, true)
	}
	tried[chosen.Host.Name] = true
	triedReason[chosen.Host.Name] = "refused earlier attempt"
	return true, nil
}

func authorizeAndWake(ctx context.Context, chosen Candidate, req PlaceRequest, hooks PlaceHooks) error {
	wakePolicy := strings.ToLower(strings.TrimSpace(req.Settings.Placement.Wake))
	if wakePolicy == "" {
		wakePolicy = WakeAsk
	}
	if wakePolicy == WakeNever && !req.AllowWake {
		return &UserError{
			Msg:  "no awake host can take this sandbox, and waking is off",
			Hint: brand.Name + " new auto --allow-wake",
			Code: "wake_refused",
			Kind: KindRefused,
		}
	}
	if chosen.Wake == WakeClassPaid && !req.AllowWake && wakePolicy != WakeAlways {
		if hooks.ConfirmPaidWake == nil {
			return &UserError{
				Msg:  fmt.Sprintf("waking paid host %s requires confirmation", chosen.Host.Name),
				Hint: brand.Name + " new auto --allow-wake",
				Code: "needs_answer",
				Kind: KindNeedsAnswer,
			}
		}
		ok, err := hooks.ConfirmPaidWake(chosen.Host)
		if err != nil {
			return err
		}
		if !ok {
			return &UserError{
				Msg:  "cancelled; nothing was started",
				Hint: brand.Name + " new auto --allow-wake",
				Code: "cancelled",
				Kind: KindCancelled,
			}
		}
	}
	if hooks.Wake != nil {
		return hooks.Wake(ctx, chosen.Host)
	}
	return nil
}

// IsRetryablePlacementErr reports whether a start error warrants trying the
// next candidate host in the placement pool (no_room, busy or draining).
func IsRetryablePlacementErr(err error) bool {
	var ue *UserError
	if !errors.As(err, &ue) {
		return false
	}
	switch ue.Code {
	case api.CodeNoRoom, api.CodeBusy, api.CodeDraining:
		return true
	default:
		return false
	}
}

func noPoolHostError(need api.Need, rejected []Candidate, s Settings, allowWake bool) error {
	wakeOff := strings.EqualFold(strings.TrimSpace(s.Placement.Wake), WakeNever) && !allowWake
	if wakeOff {
		for _, r := range rejected {
			if r.RejectCode == rejectWakeOff {
				return &UserError{
					Msg:  "no awake host can take this sandbox, and waking is off",
					Hint: brand.Name + " new auto --allow-wake",
					Code: "wake_refused",
					Kind: KindRefused,
				}
			}
		}
	}
	lvl := need.MinLevel
	if lvl == "" {
		lvl = api.LevelMicroVM
	}
	sizePart := ""
	if need.Memory > 0 {
		sizePart = FormatGiBCompact(need.Memory) + " "
	}
	ue := &UserError{
		Msg:  fmt.Sprintf("no host in the pool can take a %s%s sandbox", sizePart, lvl),
		Hint: brand.Name + " new auto --dry-run",
		Code: api.CodeNoRoom,
		Kind: KindFailed,
	}
	var maxRoom int64
	sawRoomReject := false
	for _, r := range rejected {
		if r.RejectCode == rejectNoRoom {
			sawRoomReject = true
			if r.EffectiveRoom > maxRoom {
				maxRoom = r.EffectiveRoom
			}
		}
	}
	if sawRoomReject {
		ue.Data, _ = json.Marshal(api.NoRoomData{
			Avail:   maxRoom,
			Needed:  need.Memory,
			MicroVM: lvl == api.LevelMicroVM,
		})
	}
	return ue
}
