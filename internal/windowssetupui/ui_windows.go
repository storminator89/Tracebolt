//go:build windows

package windowssetupui

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	gdi32                 = windows.NewLazySystemDLL("gdi32.dll")
	comdlg32              = windows.NewLazySystemDLL("comdlg32.dll")
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	registerClass         = user32.NewProc("RegisterClassExW")
	unregisterClass       = user32.NewProc("UnregisterClassW")
	createWindow          = user32.NewProc("CreateWindowExW")
	defWindowProc         = user32.NewProc("DefWindowProcW")
	destroyWindow         = user32.NewProc("DestroyWindow")
	getMessage            = user32.NewProc("GetMessageW")
	translateMessage      = user32.NewProc("TranslateMessage")
	dispatchMessage       = user32.NewProc("DispatchMessageW")
	isDialogMessage       = user32.NewProc("IsDialogMessageW")
	postMessage           = user32.NewProc("PostMessageW")
	postQuitMessage       = user32.NewProc("PostQuitMessage")
	sendMessage           = user32.NewProc("SendMessageW")
	setWindowText         = user32.NewProc("SetWindowTextW")
	showWindow            = user32.NewProc("ShowWindow")
	updateWindow          = user32.NewProc("UpdateWindow")
	enableWindow          = user32.NewProc("EnableWindow")
	setFocus              = user32.NewProc("SetFocus")
	setTimer              = user32.NewProc("SetTimer")
	killTimer             = user32.NewProc("KillTimer")
	messageBox            = user32.NewProc("MessageBoxW")
	loadCursor            = user32.NewProc("LoadCursorW")
	adjustWindowRect      = user32.NewProc("AdjustWindowRectExForDpi")
	getClientRect         = user32.NewProc("GetClientRect")
	getWindowRect         = user32.NewProc("GetWindowRect")
	getSysColor           = user32.NewProc("GetSysColor")
	getSysColorBrush      = user32.NewProc("GetSysColorBrush")
	fillRect              = user32.NewProc("FillRect")
	invalidateRect        = user32.NewProc("InvalidateRect")
	setTextColor          = gdi32.NewProc("SetTextColor")
	setBkColor            = gdi32.NewProc("SetBkColor")
	moveWindow            = user32.NewProc("MoveWindow")
	setWindowPos          = user32.NewProc("SetWindowPos")
	monitorFromWindow     = user32.NewProc("MonitorFromWindow")
	monitorFromRect       = user32.NewProc("MonitorFromRect")
	getMonitorInfo        = user32.NewProc("GetMonitorInfoW")
	getDpiForWindow       = user32.NewProc("GetDpiForWindow")
	getDpiForSystem       = user32.NewProc("GetDpiForSystem")
	setThreadDpiAwareness = user32.NewProc("SetThreadDpiAwarenessContext")
	createFont            = gdi32.NewProc("CreateFontW")
	deleteObject          = gdi32.NewProc("DeleteObject")
	getOpenFileName       = comdlg32.NewProc("GetOpenFileNameW")
	commDlgExtendedError  = comdlg32.NewProc("CommDlgExtendedError")
	getModuleHandle       = kernel32.NewProc("GetModuleHandleW")
	getDriveType          = kernel32.NewProc("GetDriveTypeW")
	activeWizard          atomic.Pointer[wizard]
	windowCallback        = syscall.NewCallback(windowProcedure)
)

const (
	wmDestroy         = 0x0002
	wmSize            = 0x0005
	wmGetMinMaxInfo   = 0x0024
	wmDPIChanged      = 0x02e0
	wmDisplayChange   = 0x007e
	wmSettingChange   = 0x001a
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmCommand         = 0x0111
	wmTimer           = 0x0113
	wmEraseBackground = 0x0014
	wmCtlColorStatic  = 0x0138
	colorWindow       = 5
	colorWindowText   = 8
	colorHighlight    = 13
	colorButtonFace   = 15
	colorButtonText   = 18
	ssNoPrefix        = 0x0080
	ssEndEllipsis     = 0x4000
	ssCenterImage     = 0x0200
	ssEtchedHorz      = 0x0010
	wmSetFont         = 0x0030
	wmUpdate          = 0x8001
	bmGetCheck        = 0x00f0
	bmSetCheck        = 0x00f1
	wsChild           = 0x40000000
	wsVisible         = 0x10000000
	wsTabStop         = 0x00010000
	wsVScroll         = 0x00200000
	wsBorder          = 0x00800000
	esMultiline       = 0x0004
	esAutoVScroll     = 0x0040
	esReadOnly        = 0x0800
	bsAutoCheckbox    = 0x0003
	bsMultiline       = 0x2000
	operationTimer    = 301
)

type winClass struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSmall                          uintptr
}

type point struct{ X, Y int32 }
type winMessage struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Point          point
	Private        uint32
}
type rect struct{ Left, Top, Right, Bottom int32 }

type wizard struct {
	config                           Config
	hooks                            Hooks
	flow                             flow
	window, instance, font           uintptr
	headingFont, stepFont            uintptr
	showingDialog                    bool
	dpi                              int
	layoutOK                         bool
	controls                         map[int]uintptr
	content, heading, note, selected uintptr
	pageControls                     []uintptr
	fileName                         string
	cancel                           context.CancelFunc
	done                             chan error
	progressMu                       sync.Mutex
	latestProgress                   string
	progress                         string
}

// Run starts a single native UI on a locked OS thread. It returns only after a
// running hook has returned, even when Close/Cancel is requested. The caller
// must build with -H windowsgui; the hooks own any separately allocated console.
func Run(c Config, h Hooks) error {
	if !validConfig(c, h) {
		return ErrConfiguration
	}
	if runtime.GOARCH != c.Architecture {
		return ErrConfiguration
	}
	w := &wizard{config: c, hooks: h, flow: freshFlow(c, h), controls: make(map[int]uintptr)}
	if err := selectInitialBootstrap(&w.flow, c, h); err != nil {
		return ErrConfiguration
	}
	if len(w.flow.bootstrap) != 0 {
		w.fileName = "Configuration included with Setup"
	}
	if !activeWizard.CompareAndSwap(nil, w) {
		return ErrUI
	}
	defer activeWizard.Store(nil)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, p := range []*windows.LazyProc{registerClass, unregisterClass, createWindow, defWindowProc,
		destroyWindow, getMessage, translateMessage, dispatchMessage, isDialogMessage, postMessage,
		postQuitMessage, sendMessage, setWindowText, showWindow, updateWindow, enableWindow, setFocus,
		messageBox, loadCursor, adjustWindowRect, getOpenFileName, commDlgExtendedError, setTimer, killTimer,
		getModuleHandle, getDriveType, getClientRect, getWindowRect, moveWindow, setWindowPos, monitorFromWindow, monitorFromRect, getMonitorInfo, getDpiForWindow, getDpiForSystem, setThreadDpiAwareness, createFont, deleteObject, getSysColor, getSysColorBrush, fillRect, invalidateRect, setTextColor, setBkColor} {
		if p.Find() != nil {
			return ErrUI
		}
	}
	// This optional public sidecar is selected only through the same protected
	// reader and preview as a manually chosen file. Review remains mandatory.
	w.selectAdjacentBootstrap(os.Executable, adjacentBootstrapEntries, readPublicBootstrap)
	previousDPI, _, _ := setThreadDpiAwareness.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2 (-4)
	if previousDPI == 0 {
		return ErrUI
	}
	defer setThreadDpiAwareness.Call(previousDPI)
	dpi, _, _ := getDpiForSystem.Call()
	w.dpi = int(dpi)
	w.instance, _, _ = getModuleHandle.Call(0)
	if w.instance == 0 {
		return ErrUI
	}
	cursor, _, _ := loadCursor.Call(0, 32512) // IDC_ARROW
	className := utf16("TraceboltFreshSetupWizard")
	class := winClass{WndProc: windowCallback, Instance: w.instance, Cursor: cursor,
		Background: colorWindow + 1, ClassName: className}
	class.Size = uint32(unsafe.Sizeof(class))
	if atom, _, _ := registerClass.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
		return ErrUI
	}
	defer unregisterClass.Call(uintptr(unsafe.Pointer(className)), w.instance)
	work, ok := windowWorkArea(0)
	if !ok {
		return ErrUI
	}
	frameWidth, frameHeight, ok := nonclientFrame(w.dpi)
	if !ok {
		return ErrUI
	}
	initial, ok := fitWindow(work, w.dpi, frameWidth, frameHeight)
	if !ok {
		return ErrUI
	}
	w.window, _, _ = createWindow.Call(windowExtendedStyle, uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16("Tracebolt Setup"))), windowStyle, uintptr(initial.X), uintptr(initial.Y),
		uintptr(initial.Width), uintptr(initial.Height), 0, 0, w.instance, 0)
	if w.window == 0 {
		return ErrUI
	}
	defer func() {
		// A message-pump failure cannot strand an active console-owning hook.
		if w.flow.busy {
			w.cancel()
			w.flow.complete(<-w.done)
		}
		destroyWindow.Call(w.window)
		w.releaseFonts()
	}()
	dpi, _, _ = getDpiForWindow.Call(w.window)
	w.dpi = int(dpi)
	if !w.updateFont() || !w.fitToWorkArea(nil) {
		return ErrUI
	}
	if !w.makeCommonControls() || !w.render() {
		return ErrUI
	}
	showWindow.Call(w.window, 1)
	updateWindow.Call(w.window)
	w.focusInput()
	var message winMessage
	for {
		ok, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(ok) == -1 {
			return ErrUI
		}
		if ok == 0 {
			break
		}
		if handled, _, _ := isDialogMessage.Call(w.window, uintptr(unsafe.Pointer(&message))); handled != 0 {
			continue
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&message)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
	if w.flow.busy {
		w.cancel()
		w.flow.complete(<-w.done)
	}
	return w.flow.result
}

func utf16(s string) *uint16 {
	// Callers only pass fixed or validated public text. Replacing NUL also makes
	// an accidental malformed progress update harmless to Win32 string parsing.
	p, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func windowProcedure(hwnd uintptr, message uint32, wp, lp uintptr) uintptr {
	w := activeWizard.Load()
	if w != nil && w.window == hwnd {
		switch message {
		case wmEraseBackground:
			r, _, _ := defWindowProc.Call(hwnd, uintptr(message), wp, lp)
			w.paintSetup(wp)
			return r
		case wmCtlColorStatic:
			if lp != 0 && lp == w.controls[idStep] {
				return headerLabel(wp)
			}
			// STATIC labels and read-only EDITs use the active Windows palette,
			// not a fixed light theme. Refresh the colors on every paint so
			// switching to a contrast theme doesn't leave mismatched text.
			fg, bg := uintptr(colorWindowText), uintptr(colorWindow)
			if lp != 0 && (lp == w.controls[idSelectedFile] || lp == w.controls[idReadAdmin]) {
				fg, bg = colorButtonText, colorButtonFace
			}
			foreground, _, _ := getSysColor.Call(fg)
			background, _, _ := getSysColor.Call(bg)
			setTextColor.Call(wp, foreground)
			setBkColor.Call(wp, background)
			brush, _, _ := getSysColorBrush.Call(bg)
			return brush // system-owned; never delete
		case wmSize:
			// SIZE_MINIMIZED has a zero client area and is not a failure.
			if wp != 1 {
				if !w.applyLayout() {
					w.layoutUnavailable()
				} else {
					invalidateRect.Call(hwnd, 0, 1)
				}
			}
			return 0
		case wmGetMinMaxInfo:
			w.minimumTrackingSize(lp)
			return 0
		case wmDPIChanged:
			changeLayout(w.setLayoutReady, func() bool {
				if lp == 0 {
					return false
				}
				w.dpi = int(wp & 0xffff)
				suggested := *nativeMessagePointer[rect](&lp)
				return w.updateFont() && w.fitToWorkArea(&suggested)
			}, w.applyLayout, w.layoutUnavailable)
			return 0
		case wmDisplayChange, wmSettingChange:
			changeLayout(w.setLayoutReady, func() bool {
				return w.fitToWorkArea(nil)
			}, w.applyLayout, w.layoutUnavailable)
			invalidateRect.Call(hwnd, 0, 1)
			return 0
		case wmCommand:
			if (wp >> 16) == 0 {
				w.command(int(wp & 0xffff))
			}
			return 0
		case wmClose:
			if !w.flow.choosing && !w.showingDialog {
				w.close()
			}
			return 0
		case wmQueryEndSession:
			if w.flow.allowSessionEnd() {
				return 1
			}
			w.stopWorker()
			return 0
		case wmUpdate:
			w.receiveUpdates()
			return 0
		case wmTimer:
			if wp == operationTimer {
				w.receiveUpdates()
			}
			return 0
		case wmDestroy:
			postQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := defWindowProc.Call(hwnd, uintptr(message), wp, lp)
	return r
}
