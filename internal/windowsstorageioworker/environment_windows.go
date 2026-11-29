//go:build windows

package windowsstorageioworker

import (
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowsstorageio"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowsstorageio.ErrUnavailable
	}
	return env, nil
}
