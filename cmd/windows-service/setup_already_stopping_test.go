package main

import (
	"context"
	"errors"
	"testing"

	"localrmm/internal/windowsservice"
)

// SCM can already be processing a stop requested by Services.msc or another
// authorized operator before the wizard acquires its lease. Never replay it.
func TestRemovalObservesAlreadyStoppingServiceWithoutSendingStop(t *testing.T) {
	for _, tc := range []struct {
		name       string
		next       windowsservice.State
		waitErr    error
		wantRemove bool
	}{
		{"stopped", windowsservice.Stopped, nil, true},
		{"running-again", windowsservice.Running, nil, false},
		{"different-transition", windowsservice.StartPending, nil, false},
		{"observation-timeout", windowsservice.Stopped, context.DeadlineExceeded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, waits, deletes, absence := 0, 0, 0, 0
			s := setupWizardRemovalSteps{
				receipt: func() (windowsservice.Receipt, error) { return windowsservice.Receipt{}, nil },
				inspectOwned: func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error) {
					calls++
					state := windowsservice.StopPending
					if waits > 0 {
						state = tc.next
					}
					return windowsservice.Snapshot{Exists: true, State: state}, nil
				},
				stop: func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error) {
					t.Fatal("replayed stop")
					return windowsservice.ApplyResult{}, nil
				},
				wait: func(context.Context) error {
					waits++
					if waits > 1 {
						t.Fatal("unexpected retry")
					}
					return tc.waitErr
				},
				remove: func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error) {
					deletes++
					if !tc.wantRemove || waits != 1 {
						t.Fatal("unexpected delete")
					}
					return windowsservice.ApplyResult{Requested: true, DeletePending: true, StateRetained: true}, nil
				},
				inspectRemoval: func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error) {
					absence++
					return windowsservice.Snapshot{}, nil
				}, pending: func(error) bool { return false },
			}
			err := setupWizardUninstall(context.Background(), s, func(string) {})
			if waits != 1 || (err == nil) != tc.wantRemove || (deletes == 1) != tc.wantRemove || absence != deletes || calls < 1 || (err != nil && !errors.Is(err, errSetupRemovalPending)) {
				t.Fatalf("waits=%d deletes=%d absence=%d calls=%d err=%v", waits, deletes, absence, calls, err)
			}
		})
	}
}
