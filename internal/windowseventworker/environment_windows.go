//go:build windows

package windowseventworker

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
