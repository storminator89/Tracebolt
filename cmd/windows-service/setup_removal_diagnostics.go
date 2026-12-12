package main

import (
	"context"
	"fmt"
	"localrmm/internal/windowsaccess"
	"localrmm/internal/windowsservice"
	"syscall"
)

// removalFailure preserves the operation's original public error and unwrap
// identity. detail retains a swallowed inspection/wait cause for finite
// diagnosis only; it cannot alter cancellation, retry or removal decisions.
type removalFailure struct {
	step             string
	original, detail error
}

func (e *removalFailure) Error() string { return e.original.Error() }
func (e *removalFailure) Unwrap() error { return e.original }
func (e *removalFailure) Format(s fmt.State, v rune) {
	if v == 'q' {
		fmt.Fprintf(s, "%q", e.Error())
		return
	}
	fmt.Fprint(s, e.Error())
}
func (e *removalFailure) GoString() string { return e.Error() }

var removalSteps = []string{"validate", "context", "receipt", "owned", "state", "stop", "stop-observe", "stop-state", "stop-wait", "pre-delete", "delete", "delete-result", "absence-inspect", "absence-owned", "absence-wait"}

func removalStepValid(s string) bool {
	for _, v := range removalSteps {
		if s == v {
			return true
		}
	}
	return false
}
func removalCause(err error) string {
	category := removalNativeCause(err)
	if stage, code := windowsservice.SetupDiagnostic(err); stage != "unknown" {
		return "service:" + stage + ":" + code + ":" + category
	}
	d := windowsservice.Diagnostic(err)
	if d.Phase == windowsservice.PhaseReceipt && d.Reason == windowsservice.ReasonStateRejected {
		return "receipt_rejected"
	}
	return category
}
func removalNativeCause(err error) string {
	chain, ok := setupErrorChain(err)
	if !ok {
		return "failed"
	}
	for _, e := range chain {
		switch e {
		case context.Canceled:
			return "canceled"
		case context.DeadlineExceeded:
			return "deadline"
		}
		if windowsaccess.DeniedLeaf(e) {
			return "access_denied"
		}
		if n, ok := e.(syscall.Errno); ok {
			switch n {
			case 1061:
				return "cannot_accept_control"
			case 1062:
				return "not_active"
			case 1051:
				return "dependent_services"
			case 1072:
				return "delete_pending"
			}
		}
	}
	return "failed"
}
func setupRemovalFailureText(err error) string {
	step, reason := "unknown", "failed"
	// Lease verification/closure can add a secondary error. Preserve the
	// primary removal stage with bounded, panic-contained metadata traversal;
	// never format arbitrary causes or invoke custom Is/As methods.
	if chain, valid := setupErrorChain(err); valid {
		for _, current := range chain {
			if e, ok := current.(*removalFailure); ok && e != nil && removalStepValid(e.step) {
				step = e.step
				reason = removalCause(e.detail)
				break
			}
		}
	}
	return "Service removal did not complete. Removal diagnostic: " + step + "; " + reason + ". Files, identity and grants remain; inspect retained state before any further action."
}

// setupRemovalPending accepts only one unambiguous native pending cause. A
// joined close/cancellation/configuration error must fail closed even if another
// branch contains ERROR_SERVICE_MARKED_FOR_DELETE. No arbitrary Is/As is called.
func setupRemovalPending(err error) (pending bool) {
	defer func() {
		if recover() != nil {
			pending = false
		}
	}()
	for depth := 0; err != nil && depth < 32; depth++ {
		if _, multi := err.(interface{ Unwrap() []error }); multi {
			return false
		}
		if native, ok := err.(syscall.Errno); ok {
			return native == 1072
		}
		single, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = single.Unwrap()
	}
	return false
}
