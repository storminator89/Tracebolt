package main

import (
	"context"
	"errors"
	"fmt"

	"localrmm/internal/windowspackage"
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowssetup"
)

// Only the coordinator's proven phase may establish that no writes occurred.
// A compatibility sentinel alone cannot prove that, and raw causes stay private.
func setupWizardFailure(err error, progress func(string)) {
	if outcome, ok := err.(*setupWizardOutcomeError); ok && outcome.beforeMutation {
		if errors.Is(outcome.cause, windowssetup.ErrCompatibility) {
			progress("Manager compatibility check failed before installation: the manager could not be reached, TLS could not be verified, or its response did not match this Setup contract. Check connectivity from this computer, the selected origin and approved HTTPS CA; compare manager/Setup versions. No new service, identity or scope grants were created. Never bypass TLS or silently change transport.")
			return
		}
		code := windowspackage.Code(outcome.cause)
		if errors.Is(outcome.cause, context.Canceled) {
			code = "cancelled"
		}
		progress(windowssetup.PreflightFailurePrefix + windowssetup.PreflightAdvice(code) + " Package diagnostic: " + code)
		return
	}
	if outcome, ok := err.(*setupWizardOutcomeError); ok {
		err = outcome.cause
	}
	code := windowspackage.Code(err)
	d := windowsservice.Diagnostic(err)
	progress(fmt.Sprintf("Setup stopped. Package diagnostic: %s; service phase: %s; reason: %s", code, d.Phase, d.Reason) + windowssetup.RetainedStateAdvice)
}
