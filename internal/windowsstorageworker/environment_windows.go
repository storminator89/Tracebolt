//go:build windows

package windowsstorageworker

import (
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowsstorage"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowsstorage.ErrUnavailable
	}
	return env, nil
}
