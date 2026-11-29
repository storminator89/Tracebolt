//go:build windows

package windowspatchworker

import (
	"localrmm/internal/windowspatchcontext"
	"localrmm/internal/windowsservice"
)

func workerEnvironment() ([]string, error) {
	env, err := windowsservice.ObservationWorkerEnvironment()
	if err != nil {
		return nil, windowspatchcontext.ErrUnavailable
	}
	return env, nil
}
