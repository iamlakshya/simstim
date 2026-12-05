package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/guest"
)

var errFreezeRenewFailed = errors.New("microvm freeze renewal failed")

// acquireMicroVMFreeze requests an initial guest filesystem freeze, validates
// FreezeResp and lease age conservatively from request submission, and starts
// the lease-aware renewer. If the response is invalid or arrives too late for
// the granted lease, it thaws best-effort and returns an error.
func (s *Supervisor) acquireMicroVMFreeze(
	parentCtx context.Context,
	reqMaxMS int,
	callTimeout time.Duration,
	onRenewFail func(),
) (thaw func(), renewStop func(), renewErr func() error, err error) {
	var thawOnce sync.Once
	thawNow := func() {
		thawOnce.Do(func() {
			tctx, tcancel := context.WithTimeout(context.WithoutCancel(parentCtx), callTimeout)
			defer tcancel()
			_, _ = s.ctlCall(tctx, "thaw", map[string]any{})
		})
	}
	wait := callTimeout
	if reqLease := time.Duration(reqMaxMS) * time.Millisecond; reqLease > 0 && reqLease < wait {
		wait = reqLease
	}
	sentAt := time.Now()
	fctx, fcancel := context.WithTimeout(parentCtx, wait)
	resp, cerr := s.ctlCall(fctx, "freeze", guest.FreezeReq{MaxMS: reqMaxMS})
	fcancel()
	if cerr != nil {
		return func() {}, nil, nil, fmt.Errorf("guest freeze failed: %w", cerr)
	}
	if !resp.OK {
		msg := "guest freeze failed"
		if resp.Error != nil && resp.Error.Message != "" {
			msg = resp.Error.Message
		}
		return func() {}, nil, nil, errors.New(msg)
	}
	var fr guest.FreezeResp
	if uerr := json.Unmarshal(resp.Result, &fr); uerr != nil || !fr.Frozen || fr.MaxMS <= 0 {
		thawNow()
		return func() {}, nil, nil, errors.New("guest freeze returned invalid response")
	}
	grantedMS := fr.MaxMS
	if reqMaxMS > 0 && grantedMS > reqMaxMS {
		grantedMS = reqMaxMS
	}
	leaseEnd := sentAt.Add(time.Duration(grantedMS) * time.Millisecond)
	if !time.Now().Before(leaseEnd) {
		thawNow()
		return func() {}, nil, nil, errors.New("guest freeze reply arrived after freeze lease expired")
	}
	renewStop, renewErr = s.startFreezeRenewerWithLease(parentCtx, grantedMS, leaseEnd, callTimeout, onRenewFail)
	return thawNow, renewStop, renewErr, nil
}

// startFreezeRenewerWithLease sends ctl "freeze" renewals before leaseEnd while
// a microvm disk copy is in progress so the guest watchdog never thaws mid-copy.
// Expiry is tracked conservatively from each request submission; if any renewal
// fails or arrives after leaseEnd, the error is latched immediately and onFail
// (when non-nil) is invoked (isolation spec 6.5).
func (s *Supervisor) startFreezeRenewerWithLease(
	parentCtx context.Context,
	maxMS int,
	initialLeaseEnd time.Time,
	callTimeout time.Duration,
	onFail func(),
) (stop func(), checkErr func() error) {
	done := make(chan struct{})
	stopped := make(chan struct{})

	var (
		mu       sync.Mutex
		leaseEnd = initialLeaseEnd
		latched  error
		stopOnce sync.Once
	)
	setErr := func(err error) {
		mu.Lock()
		first := latched == nil
		if first {
			latched = err
		}
		mu.Unlock()
		if first && onFail != nil {
			onFail()
		}
	}
	checkErr = func() error {
		mu.Lock()
		defer mu.Unlock()
		return latched
	}

	go func() {
		defer close(stopped)
		for {
			mu.Lock()
			curEnd := leaseEnd
			mu.Unlock()
			delay := freezeRenewDelay(maxMS, curEnd)
			if delay <= 0 {
				setErr(fmt.Errorf("%w: freeze lease expired before renewal", errFreezeRenewFailed))
				return
			}
			timer := time.NewTimer(delay)
			select {
			case <-done:
				timer.Stop()
				return
			case <-parentCtx.Done():
				timer.Stop()
				setErr(fmt.Errorf("%w: %w", errFreezeRenewFailed, parentCtx.Err()))
				return
			case <-timer.C:
			}
			nextEnd, err := s.renewFreezeLeaseOnce(parentCtx, maxMS, curEnd, callTimeout)
			if err != nil {
				setErr(err)
				return
			}
			mu.Lock()
			leaseEnd = nextEnd
			mu.Unlock()
		}
	}()

	stop = func() {
		stopOnce.Do(func() {
			mu.Lock()
			if latched == nil && !time.Now().Before(leaseEnd) {
				latched = fmt.Errorf("%w: guest freeze lease expired before copy finished", errFreezeRenewFailed)
			}
			mu.Unlock()
			close(done)
			<-stopped
		})
	}
	return stop, checkErr
}

func freezeRenewDelay(maxMS int, end time.Time) time.Duration {
	rem := time.Until(end)
	if rem <= 0 {
		return 0
	}
	delay := min(time.Duration(maxMS/2)*time.Millisecond, rem/2)
	if delay < 10*time.Millisecond && rem > 10*time.Millisecond {
		delay = 10 * time.Millisecond
	}
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	return delay
}

func (s *Supervisor) renewFreezeLeaseOnce(
	parentCtx context.Context,
	maxMS int,
	curEnd time.Time,
	callTimeout time.Duration,
) (time.Time, error) {
	renewSent := time.Now()
	rem := curEnd.Sub(renewSent)
	if rem <= 0 {
		return time.Time{}, fmt.Errorf("%w: freeze lease expired before renewal", errFreezeRenewFailed)
	}
	rctx, rcancel := context.WithTimeout(parentCtx, min(callTimeout, rem))
	resp, err := s.ctlCall(rctx, "freeze", guest.FreezeReq{MaxMS: maxMS, Renew: true})
	rcancel()
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", errFreezeRenewFailed, err)
	}
	if !resp.OK {
		msg := "guest refused freeze renewal"
		if resp.Error != nil && resp.Error.Message != "" {
			msg = resp.Error.Message
		}
		return time.Time{}, fmt.Errorf("%w: %s", errFreezeRenewFailed, msg)
	}
	var fr guest.FreezeResp
	if uerr := json.Unmarshal(resp.Result, &fr); uerr != nil || !fr.Frozen || !fr.Renewed || fr.MaxMS <= 0 {
		return time.Time{}, fmt.Errorf("%w: guest freeze expired before renewal", errFreezeRenewFailed)
	}
	if !time.Now().Before(curEnd) {
		return time.Time{}, fmt.Errorf("%w: renewal reply arrived after freeze lease expired", errFreezeRenewFailed)
	}
	nextMS := min(fr.MaxMS, maxMS)
	return renewSent.Add(time.Duration(nextMS) * time.Millisecond), nil
}
