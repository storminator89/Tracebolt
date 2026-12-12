package windowspackage

import (
	"errors"
	"io/fs"
	"testing"
)

func TestServiceCreationAccessProbe(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "private", Err: fs.ErrPermission}
	for _, tc := range []struct {
		name              string
		h                 uintptr
		openErr, closeErr error
		code              string
		closes            int
	}{
		{"allowed", 42, nil, nil, "none", 1},
		{"denied", 0, denied, nil, "service-access-denied", 0},
		{"unverified", 0, errors.New("private"), nil, "service-inspection", 0},
		{"invalid handle", 0, nil, nil, "service-inspection", 0},
		{"failed close", 42, nil, denied, "close-failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closes := 0
			err := checkServiceCreationAccess(func(machine, db *uint16, rights uint32) (uintptr, error) {
				if machine != nil || db != nil || rights != 3 {
					t.Fatal("unexpected SCM target or permissions")
				}
				return tc.h, tc.openErr
			}, func(h uintptr) error {
				closes++
				if h != 42 {
					t.Fatal(h)
				}
				return tc.closeErr
			})
			if Code(err) != tc.code || closes != tc.closes || errors.Is(err, denied) {
				t.Fatalf("unexpected result %v (%d closes)", err, closes)
			}
		})
	}
}
func TestPackagePathAccessDoesNotImplyAbsence(t *testing.T) {
	if Code(pathFailure("absence-unverified", fs.ErrNotExist)) != "absence-unverified" {
		t.Fatal("unverified path treated as absent")
	}
	e := &fs.PathError{Op: "read", Path: "private", Err: fs.ErrPermission}
	if err := pathFailure("absence-unverified", e); Code(err) != "folder-access-denied" || errors.Is(err, e) {
		t.Fatal(err)
	}
}
