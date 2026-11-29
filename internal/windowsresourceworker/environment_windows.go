//go:build windows

package windowsresourceworker

import (
	"localrmm/internal/windowsresourcecontext"
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowsresourcecontext.ErrUnavailable
	}
	return env, nil
}
