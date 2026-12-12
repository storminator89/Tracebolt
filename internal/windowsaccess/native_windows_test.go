package windowsaccess

import (
	"fmt"
	"golang.org/x/sys/windows"
	"testing"
)

func TestNativeDenied(t *testing.T) {
	for _, e := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_PRIVILEGE_NOT_HELD, windows.ERROR_ELEVATION_REQUIRED, windows.STATUS_ACCESS_DENIED, windows.STATUS_PRIVILEGE_NOT_HELD} {
		if !Denied(fmt.Errorf("open: %w", e)) {
			t.Fatal(e)
		}
	}
	for _, e := range []error{windows.ERROR_SHARING_VIOLATION, windows.ERROR_SERVICE_DOES_NOT_EXIST, windows.STATUS_OBJECT_NAME_NOT_FOUND} {
		if Denied(e) {
			t.Fatal(e)
		}
	}
}
