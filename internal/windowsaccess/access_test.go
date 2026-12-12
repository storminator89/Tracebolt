package windowsaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

func TestDenied(t *testing.T) {
	for _, e := range []error{nil, fs.ErrNotExist, errors.New("access denied"), errors.New("0x80070005")} {
		if Denied(e) {
			t.Fatal("false permission failure")
		}
	}
	if !Denied(fmt.Errorf("open: %w", fs.ErrPermission)) {
		t.Fatal("lost wrapped permission")
	}
}
func TestHRESULTDenied(t *testing.T) {
	for _, hr := range []uint32{0x80070005, 0x80041003, 0x80070522, 0x800702e4} {
		if !HRESULTDenied(hr) {
			t.Fatalf("missed %x", hr)
		}
	}
	for _, hr := range []uint32{0, 1, 5, 1314, 740, 0x80070002, 0x8004100e, 0x80040154, 0x80004005} {
		if HRESULTDenied(hr) {
			t.Fatalf("false denial %x", hr)
		}
	}
}

type hostileCause struct{}

func (hostileCause) Error() string { panic("formatted cause") }
func (hostileCause) Is(error) bool { panic("called custom Is") }
func (hostileCause) Unwrap() error { panic("unbounded traversal") }
func TestDeniedLeafNeverCallsUnknownMethods(t *testing.T) {
	if DeniedLeaf(hostileCause{}) || DeniedLeaf(syscall.Errno(1060)) || !DeniedLeaf(fs.ErrPermission) {
		t.Fatal("invalid leaf classification")
	}
}
