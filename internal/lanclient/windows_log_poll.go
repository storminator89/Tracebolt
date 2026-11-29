package lanclient

import (
	"context"
	"time"
)

const (
	windowsLogPollInterval       = 3 * time.Second
	windowsLogCapabilityInterval = 30 * time.Second
	windowsLogAttemptBudget      = 20 * time.Second
)

// A foreground poll may use its own recently acknowledged capability. The
// local consent is still read for every attempt, and each claim and delivery
// must pass the original consent checks. One-shot sends bypass this cache.
type windowsLogCapability[T comparable] struct {
	consent        T
	acknowledgedAt time.Time
}

func (c *windowsLogCapability[T]) report(ctx context.Context, now time.Time, consent T, advertise func(context.Context, T) error) error {
	if c != nil && consent == c.consent && !c.acknowledgedAt.IsZero() && !now.Before(c.acknowledgedAt) && now.Sub(c.acknowledgedAt) < windowsLogCapabilityInterval {
		return nil
	}
	if c != nil {
		c.acknowledgedAt = time.Time{}
	}
	if err := advertise(ctx, consent); err != nil {
		return err
	}
	if c != nil {
		c.consent, c.acknowledgedAt = consent, now
	}
	return nil
}

func startWindowsLogPoll[T comparable](ctx context.Context, run func(context.Context, *windowsLogCapability[T]) string) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var heartbeat windowsLogCapability[T]
		delay := windowsLogPollInterval
		for ctx.Err() == nil {
			attempt, stop := context.WithTimeout(ctx, windowsLogAttemptBudget)
			outcome := run(attempt, &heartbeat)
			stop()
			switch outcome {
			case "disabled", "denied", "state_unavailable":
				delay = windowsLogCapabilityInterval
			case "unavailable":
				delay = min(delay*2, windowsLogCapabilityInterval)
			default:
				delay = windowsLogPollInterval
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}
