//go:build linux

package lanclient

import (
	"context"
	"errors"
	"testing"
)

// The 2,049-row loopback tests verify identity, replay and complete paging,
// not whether a whole phase fits in a single wall-clock burst. Keep the real
// sender budget; only a child deadline may resume. An intentionally lost ACK
// must return to the test for the restart, even if the child deadline races it.
func retryFixtureBurstDeadline[T any](t *testing.T, parent context.Context, burst func(context.Context) (T, error), stop func() bool) (T, error) {
	t.Helper()
	for n := 0; ; n++ {
		report, err := burst(parent)
		if !errors.Is(err, context.DeadlineExceeded) || parent.Err() != nil || stop() {
			return report, err
		}
		if n >= 3 {
			t.Fatalf("fixture failed to reach its checkpoint after four bounded bursts: %v", err)
		}
	}
}
