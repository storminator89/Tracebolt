package lanclient

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWindowsContextPrefetchGuardOrderAndCache(t *testing.T) {
	providerErr := errors.New("fixture failure")
	for _, tc := range []struct {
		name                                                 string
		denyBefore, denyAfter, missing, cancel, failProvider bool
		wantCalls                                            string
		wantErr                                              error
	}{
		{name: "denied before missing provider", denyBefore: true, missing: true, wantCalls: "check", wantErr: ErrState},
		{name: "missing provider", missing: true, wantCalls: "check", wantErr: ErrConfiguration},
		{name: "revocation overrides cancellation and error", denyAfter: true, cancel: true, failProvider: true, wantCalls: "check/request/read/check", wantErr: ErrState},
		{name: "cancellation overrides error", cancel: true, failProvider: true, wantCalls: "check/request/read/check", wantErr: context.Canceled},
		{name: "provider error", failProvider: true, wantCalls: "check/request/read/check", wantErr: ErrObservation},
		{name: "cache successful read", wantCalls: "check/request/read/check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls []string
			var collector func(context.Context, string) (string, error)
			if !tc.missing {
				collector = func(_ context.Context, request string) (string, error) {
					calls = append(calls, "read")
					if tc.cancel {
						cancel()
					}
					if tc.failProvider {
						return "", providerErr
					}
					return request, nil
				}
			}
			job := prefetchWindowsContext(&collector, func() bool {
				before := len(calls) == 0
				calls = append(calls, "check")
				return (before && !tc.denyBefore) || (!before && !tc.denyAfter)
			}, func() string {
				calls = append(calls, "request")
				return "original"
			})
			if len(calls) != 0 {
				t.Fatal("scheduling performed a read before the job ran")
			}
			if err := job(ctx); err != tc.wantErr || strings.Join(calls, "/") != tc.wantCalls {
				t.Fatalf("job: calls %v, error %v", calls, err)
			}
			if !tc.missing {
				before := len(calls)
				got, err := collector(ctx, "second")
				if tc.wantErr == nil {
					if got != "original" || err != nil || len(calls) != before {
						t.Fatal("successful result was not cached for assembly")
					}
				} else if len(calls) != before+1 {
					t.Fatal("failed attempt replaced the original provider")
				}
			}
		})
	}
}
