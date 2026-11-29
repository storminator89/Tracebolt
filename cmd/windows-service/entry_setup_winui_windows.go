//go:build windows && cgo && tracebolt_setup && tracebolt_winui

package main

import "C"

import (
	"unsafe"

	"localrmm/internal/windowssetupui"
)

// Preview packages may review real public configuration but are never allowed
// to call an install/removal hook. In particular elevated, unsigned, and
// self-contained WinUI publishes do not prove trusted dependency placement.
// There is no command-line, per-request, build-flag, or environment override.
var nativeWinUI = winUIBackend{
	newSession: func() (winUISession, error) {
		config, hooks, err := prepareSetupWizard()
		if err != nil {
			return nil, err
		}
		session, err := windowssetupui.NewSession(config, hooks)
		if err != nil {
			return nil, err
		}
		session.SelectLocalAdjacent()
		return session, nil
	},
}

// TBSetupExchange is an in-process UTF-8 interface. Request and reply lengths
// exclude a terminator. The caller owns both buffers for the duration of this
// call and must supply at least 64 KiB of writable reply space. No C pointer is
// retained. Insufficient/invalid buffers fail before dispatching any command.
//
//export TBSetupExchange
func TBSetupExchange(request *C.char, requestLen C.int, reply *C.char, replyCap C.int) C.int {
	if request == nil || requestLen <= 0 || requestLen > winUIRequestMax || reply == nil || replyCap < winUIResponseMax {
		return -1
	}
	raw := C.GoBytes(unsafe.Pointer(request), requestLen)
	defer clear(raw)
	response := nativeWinUI.exchange(raw)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(reply)), len(response)), response)
	return C.int(len(response))
}

// Required for -buildmode=c-shared. Never dispatch CLI/service operations from
// the DLL entry; the standalone service and legacy GUI have separate entries.
func main() {}
