//go:build windows

package windowssecurityworker

import (
	"localrmm/internal/windowssecurity"
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowssecurity.ErrUnavailable
	}
	return env, nil
}
