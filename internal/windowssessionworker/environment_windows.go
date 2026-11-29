//go:build windows

package windowssessionworker

import (
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowssessions"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowssessions.ErrUnavailable
	}
	return env, nil
}
