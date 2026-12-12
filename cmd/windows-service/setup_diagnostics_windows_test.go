//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Constants only: no SCM, filesystem, console or other native operation.
func TestSetupWindowsPermissionCauseHasFiniteStartupCode(t *testing.T) {
	for _, stage := range []string{"startup_activate", "service_start"} {
		for _, err := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_PRIVILEGE_NOT_HELD, windows.ERROR_ELEVATION_REQUIRED, windows.STATUS_ACCESS_DENIED, windows.STATUS_PRIVILEGE_NOT_HELD} {
			returned := setupFailed(stage, err)
			assertSetupDiagnosis(t, returned, stage, "access_denied")
		}
	}
}
