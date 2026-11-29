package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"localrmm/internal/windowsservice"
)

// Synchronous fakes cancel as each step returns. Existing effects must be recorded
// truthfully, but canceling must not authorize the next independent mutation.
func TestFreshReadSetupCancellationBetweenEffects(t *testing.T) {
	effects := []string{"journal", "install-disabled", "prepare", "claim", "activate-identity", "configure", "activate-startup", "start"}
	for _, tc := range []struct {
		at       string
		applied  int
		phase    string
		prepared bool
	}{
		{"validate", 0, "", false},
		{"journal", 1, "", false}, // the acquired journal still gets its intent
		{"write-intent.json", 1, "", false},
		{"install-disabled", 2, "install-started", false}, // keep service receipt
		{"write-receipt.json", 2, "install-started", false},
		{"fresh-scopes", 2, "install-started", false},
		{"prepare", 3, "install-started", true}, // keep prepared receipt
		{"claim-started", 3, "claim-started", true},
		{"activation-started", 4, "activation-started", true},
		{"grants-started", 5, "grants-started", true},
		{"startup-transition-started", 6, "startup-transition-started", true},
		{"configured", 7, "configured", true},
	} {
		t.Run(tc.at, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &readSetupFixture{after: func(at string) {
				if at == tc.at {
					cancel()
				}
			}}
			result, err := setupReadObservation(ctx, "fixture", freshReadAdminSetupConsent(false), freshReadAdminFixtureHooks(f))
			if result != nil || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v %v", result, err)
			}
			var got []string
			writes, closes := 0, 0
			for _, step := range f.steps {
				if slices.Contains(effects, step) {
					got = append(got, step)
				}
				if step == "write-intent.json" {
					writes++
				}
				if step == "close" {
					closes++
				}
			}
			journals := 0
			if tc.applied > 0 {
				journals = 1
			}
			if !slices.Equal(got, effects[:tc.applied]) || writes != journals || closes != journals {
				t.Fatalf("unexpected effects/intent/close: %v, writes=%d closes=%d", got, writes, closes)
			}
			phase := ""
			if f.record.ReadSetup != nil {
				phase = f.record.ReadSetup.Phase
			}
			if phase != tc.phase || f.record.Prepared != tc.prepared || f.record.Service.Complete != (tc.applied >= 2) {
				t.Fatalf("wrong retained phase/receipt: %q, prepared=%v complete=%v", phase, f.record.Prepared, f.record.Service.Complete)
			}
		})
	}
}

func TestSetupCanceledDuringOwnershipCheckNeverStartsEnrollment(t *testing.T) {
	f := &setupFixture{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := f.operations()
	verify := s.verifyOwned
	s.verifyOwned = func(ctx context.Context, r windowsservice.Receipt) error {
		err := verify(ctx, r)
		cancel()
		return err
	}
	if result, err := setup(ctx, "fixture", s); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected result: %v, %v", result, err)
	}
	if !f.prepared || slices.Contains(f.steps, "enroll") || slices.Contains(f.steps, "start") || f.steps[len(f.steps)-1] != "close" {
		t.Fatalf("incorrect retained setup state: %v", f.steps)
	}
}
