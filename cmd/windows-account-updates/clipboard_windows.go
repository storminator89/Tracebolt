//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	clipboardUser32   = windows.NewLazySystemDLL("user32.dll")
	clipboardKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	openClipboard     = clipboardUser32.NewProc("OpenClipboard")
	getClipboardData  = clipboardUser32.NewProc("GetClipboardData")
	closeClipboard    = clipboardUser32.NewProc("CloseClipboard")
	globalSize        = clipboardKernel32.NewProc("GlobalSize")
	globalLock        = clipboardKernel32.NewProc("GlobalLock")
	globalUnlock      = clipboardKernel32.NewProc("GlobalUnlock")
)

// The operator explicitly chooses PASTE after seeing the destination and scope.
// Read one bounded Unicode text item without printing it,
// searching the clipboard, or changing its contents.
func copiedUploadCode() ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const unicodeText = 13
	const minimumBytes = (uploadCodeLength + 1) * 2
	const maximumBytes = 4096
	if ok, _, _ := openClipboard.Call(0); ok == 0 {
		return nil, errors.New("Windows clipboard is busy")
	}
	defer closeClipboard.Call()
	handle, _, _ := getClipboardData.Call(unicodeText)
	if handle == 0 {
		return nil, errCopiedCode
	}
	size, _, _ := globalSize.Call(handle)
	if size < minimumBytes || size > maximumBytes {
		return nil, errCopiedCode
	}
	address, _, _ := globalLock.Call(handle)
	if address == 0 {
		return nil, errCopiedCode
	}
	defer globalUnlock.Call(handle)
	var data [uploadCodeLength + 1]uint16
	defer clear(data[:])
	var read uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), address, (*byte)(unsafe.Pointer(&data[0])), minimumBytes, &read); err != nil || read != minimumBytes {
		return nil, errCopiedCode
	}
	return decodeCopiedUploadCode(&data)
}

const uploadCodeLength = 43

var errCopiedCode = errors.New("copy the one-time dashboard code in the Windows browser before choosing PASTE")

func decodeCopiedUploadCode(data *[uploadCodeLength + 1]uint16) ([]byte, error) {
	if data[uploadCodeLength] != 0 {
		return nil, errCopiedCode
	}
	var code [uploadCodeLength]byte
	defer clear(code[:])
	for index, character := range data[:uploadCodeLength] {
		if character > 0x7f {
			return nil, errCopiedCode
		}
		code[index] = byte(character)
	}
	var decoded [32]byte
	defer clear(decoded[:])
	if size, err := base64.RawURLEncoding.Strict().Decode(decoded[:], code[:]); err != nil || size != len(decoded) {
		return nil, errCopiedCode
	}
	return append([]byte(nil), code[:]...), nil
}
