package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"localrmm/internal/windowsservice"
	"localrmm/internal/windowssetup"
)

func TestSetupWizardInstallCancellationBoundaries(t *testing.T) {
	order := []string{"validate", "preflight-progress", "preflight", "manager-progress", "manager", "console", "provision-progress", "provision", "install"}
	for i, at := range order {
		t.Run(at, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var got []string
			hit := func(name string) {
				got = append(got, name)
				if name == at {
					cancel()
				}
			}
			s := setupWizardInstallSteps{
				validate:  func([]byte) error { hit("validate"); return nil },
				preflight: func(context.Context) error { hit("preflight"); return nil },
				compatibility: func(ctx context.Context, _ []byte) error {
					hit("manager")
					if ctx.Err() != nil {
						// The real transport exposes only its finite compatibility error.
						return windowssetup.ErrCompatibility
					}
					return nil
				},
				console: func() (func() error, error) {
					hit("console")
					return func() error { hit("console-close"); return nil }, nil
				},
				provision: func(context.Context, []byte) (string, func() error, error) {
					hit("provision")
					return "fixture", func() error { hit("pins-close"); return nil }, nil
				},
				install: func(context.Context, string) error { hit("install"); return nil },
			}
			progress := []string{"preflight-progress", "manager-progress", "provision-progress"}
			err := setupWizardInstall(ctx, nil, s, func(string) {
				if len(progress) == 0 {
					t.Fatal("unexpected extra progress")
				}
				hit(progress[0])
				progress = progress[1:]
			})
			// No later step should run. Only handles already acquired should
			// be closed, exactly once and in reverse order of acquisition.
			want := slices.Clone(order[:i+1])
			beforeMutation := !slices.Contains(want, "provision")
			if !beforeMutation {
				want = append(want, "pins-close")
			}
			if slices.Contains(want, "console") {
				want = append(want, "console-close")
			}
			if !slices.Equal(got, want) {
				t.Errorf("events: got %v, want %v", got, want)
			}
			if at == "install" {
				// A late cancellation must not undo a confirmed installation.
				if err != nil {
					t.Errorf("completed installation lost: %v", err)
				}
				return
			}
			var outcome *setupWizardOutcomeError
			if !errors.As(err, &outcome) || outcome.beforeMutation != beforeMutation || !errors.Is(err, context.Canceled) {
				t.Errorf("wrong cancellation outcome: %#v (beforeMutation should be %t)", outcome, beforeMutation)
			}
		})
	}
}

func TestSetupWizardRemovalCancellationBoundaries(t *testing.T) {
	order := []string{"receipt", "running", "stop-progress", "stop", "stopped", "delete-progress", "delete", "pending-progress", "absence"}
	for i, at := range order {
		t.Run(at, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var got []string
			hit := func(event string) {
				got = append(got, event)
				if event == at {
					cancel()
				}
			}
			stopped := false
			s := setupWizardRemovalSteps{
				receipt: func() (windowsservice.Receipt, error) {
					hit("receipt")
					return windowsservice.Receipt{}, nil
				},
				inspectOwned: func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error) {
					if stopped {
						hit("stopped")
						return windowsservice.Snapshot{Exists: true, State: windowsservice.Stopped}, nil
					}
					hit("running")
					return windowsservice.Snapshot{Exists: true, State: windowsservice.Running}, nil
				},
				stop: func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error) {
					hit("stop")
					stopped = true
					return windowsservice.ApplyResult{Requested: true}, nil
				},
				remove: func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error) {
					hit("delete")
					return windowsservice.ApplyResult{Requested: true, DeletePending: true, StateRetained: true}, nil
				},
				inspectRemoval: func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error) {
					hit("absence")
					return windowsservice.Snapshot{}, nil
				},
				pending: func(error) bool { return false },
				wait:    func(context.Context) error { t.Fatal("unexpected wait"); return nil },
			}
			steps := []string{"stop-progress", "delete-progress", "pending-progress"}
			err := setupWizardUninstall(ctx, s, func(string) {
				if len(steps) == 0 {
					t.Fatal("announced removal without uninterrupted confirmation")
				}
				hit(steps[0])
				steps = steps[1:]
			})
			if !slices.Equal(got, order[:i+1]) {
				t.Errorf("events: got %v, want %v", got, order[:i+1])
			}
			var failure *removalFailure
			if !errors.As(err, &failure) || !errors.Is(failure.detail, context.Canceled) {
				t.Fatalf("missing cancellation diagnosis: %v", err)
			}
			if slices.Contains(got, "delete") && !errors.Is(err, errSetupRemovalPending) {
				t.Fatal("deletion request cannot be reversed by cancellation")
			}
		})
	}
}
