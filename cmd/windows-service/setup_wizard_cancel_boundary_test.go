package main

import (
	"context"
	"errors"
	"slices"
	"testing"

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
