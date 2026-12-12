// Package windowsaccess recognizes permission failures without retaining native
// messages. Classifications are for diagnostics only, never authorization.
package windowsaccess

import (
	"errors"
	"io/fs"
	"syscall"
)

// Denied recognizes errors from local file and service APIs, including wrappers.
func Denied(err error) bool {
	return errors.Is(err, fs.ErrPermission) || nativeDenied(err)
}

// HRESULTDenied accepts the 32-bit HRESULT, not GetLastError or a success code.
func HRESULTDenied(hr uint32) bool {
	switch hr {
	case 0x80070005, // E_ACCESSDENIED
		0x80041003, // WBEM_E_ACCESS_DENIED
		0x80070522, // HRESULT_FROM_WIN32(ERROR_PRIVILEGE_NOT_HELD)
		0x800702e4: // HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED)
		return true
	}
	return false
}

// DeniedLeaf is for the bounded setup diagnostic walker. Never call methods
// on an unknown cause. Win32 numbers here also support portable SCM fixtures.
func DeniedLeaf(err error) bool {
	if n, ok := err.(syscall.Errno); ok {
		return n == 5 || n == 740 || n == 1314 || n.Is(fs.ErrPermission)
	}
	return err == fs.ErrPermission || deniedStatus(err)
}
