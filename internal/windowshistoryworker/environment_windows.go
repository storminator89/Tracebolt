//go:build windows

package windowshistoryworker

import (
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, ErrUnavailable
	}
	return env, nil
}
