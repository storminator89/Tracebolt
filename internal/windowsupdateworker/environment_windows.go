//go:build windows

package windowsupdateworker

import (
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowsupdates"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowsupdates.ErrUnavailable
	}
	return env, nil
}
