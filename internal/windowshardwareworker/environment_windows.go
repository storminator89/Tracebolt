//go:build windows

package windowshardwareworker

import (
	"localrmm/internal/windowshardware"
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowshardware.ErrUnavailable
	}
	return env, nil
}
