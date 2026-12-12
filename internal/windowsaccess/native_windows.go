package windowsaccess

import (
	"errors"
	"golang.org/x/sys/windows"
)

func nativeDenied(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) ||
		errors.Is(err, windows.ERROR_ELEVATION_REQUIRED) ||
		errors.Is(err, windows.STATUS_ACCESS_DENIED) ||
		errors.Is(err, windows.STATUS_PRIVILEGE_NOT_HELD)
}

func deniedStatus(err error) bool {
	return err == windows.STATUS_ACCESS_DENIED || err == windows.STATUS_PRIVILEGE_NOT_HELD
}
