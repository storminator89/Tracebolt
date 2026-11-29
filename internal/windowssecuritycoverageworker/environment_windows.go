//go:build windows

package windowssecuritycoverageworker

import (
	"localrmm/internal/windowssecuritycoverage"
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowssecuritycoverage.ErrUnavailable
	}
	return env, nil
}
