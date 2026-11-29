package lanclient

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWindowsLogCapabilityOnlyReusesFreshAcknowledgedConsent(t *testing.T) {
	ctx := context.Background()
	var heartbeat windowsLogCapability[string]
	now := time.Now()
	transport := errors.New("fixture transport")
	calls := 0
	var advertiseErr error
	advertise := func(context.Context, string) error {
		calls++
		return advertiseErr
	}
	for _, step := range []struct {
		after   time.Duration
		consent string
		err     error
		calls   int
	}{
		{0, "first-enabled", nil, 1},
		{windowsLogPollInterval, "first-enabled", nil, 1},
		{windowsLogCapabilityInterval, "first-enabled", transport, 2},
		{windowsLogCapabilityInterval + time.Second, "first-enabled", nil, 3},
		{windowsLogCapabilityInterval + 2*time.Second, "replacement-grant", nil, 4},
		{windowsLogCapabilityInterval + 3*time.Second, "disabled", nil, 5},
		{windowsLogCapabilityInterval, "disabled", nil, 6},
	} {
		advertiseErr = step.err
		if err := heartbeat.report(ctx, now.Add(step.after), step.consent, advertise); !errors.Is(err, step.err) || calls != step.calls {
			t.Fatalf("heartbeat used an unacknowledged, stale or replaced grant: error=%v calls=%d", err, calls)
		}
	}
}

func TestWindowsLogPollJoinsOwnedAttemptOnStop(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})
	stop := startWindowsLogPoll(context.Background(), func(ctx context.Context, heartbeat *windowsLogCapability[string]) string {
		defer close(finished)
		if heartbeat == nil {
			t.Error("foreground attempt needs its own heartbeat")
		}
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > windowsLogAttemptBudget {
			t.Error("foreground attempt has no bounded deadline")
		}
		close(started)
		<-ctx.Done()
		return "unavailable"
	})
	defer stop()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("log polling must start without waiting for telemetry")
	}
	stop()
	select {
	case <-finished:
	default:
		t.Fatal("stop returned before its attempt exited")
	}
}
