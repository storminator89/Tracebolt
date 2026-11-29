//go:build windows

package windowssetupui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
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
	adjacentBootstrapPrefix = "tracebolt-bootstrap-invite_"
	maxAdjacentEntries      = 4096
	wmDestroy               = 0x0002
	wmSize                  = 0x0005
	wmGetMinMaxInfo         = 0x0024
	wmDPIChanged            = 0x02e0
	wmDisplayChange         = 0x007e
	wmSettingChange         = 0x001a
	wmClose                 = 0x0010
	wmQueryEndSession       = 0x0011
	wmCommand               = 0x0111
	wmTimer                 = 0x0113
	wmEraseBackground       = 0x0014
	wmCtlColorStatic        = 0x0138
	colorWindow             = 5
	colorWindowText         = 8
	colorHighlight          = 13
	colorButtonFace         = 15
	colorButtonText         = 18
	ssNoPrefix              = 0x0080
	ssEndEllipsis           = 0x4000
	ssCenterImage           = 0x0200
	ssEtchedHorz            = 0x0010
	wmSetFont               = 0x0030
	wmUpdate                = 0x8001
	bmGetCheck              = 0x00f0
	bmSetCheck              = 0x00f1
	wsChild                 = 0x40000000
	wsVisible               = 0x10000000
	wsTabStop               = 0x00010000
	wsVScroll               = 0x00200000
	wsBorder                = 0x00800000
	esMultiline             = 0x0004
	esAutoVScroll           = 0x0040
	esReadOnly              = 0x0800
	bsAutoCheckbox          = 0x0003
	bsMultiline             = 0x2000
	operationTimer          = 301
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

// This is the Windows SDK layout, excluding its legacy _MAC-only fields.
// On both supported 64-bit targets OPENFILENAMEW is exactly 152 bytes.
type openFileName struct {
	Size                         uint32
	Owner, Instance              uintptr
	Filter, CustomFilter         *uint16
	MaxCustomFilter, FilterIndex uint32
	File                         *uint16
	MaxFile                      uint32
	FileTitle                    *uint16
	MaxFileTitle                 uint32
	InitialDir, Title            *uint16
	Flags                        uint32
	FileOffset, FileExtension    uint16
	DefaultExtension             *uint16
	CustomData, Hook             uintptr
	TemplateName                 *uint16
	Reserved                     uintptr
	ReservedWord, FlagsEx        uint32
}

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

func adjacentBootstrapEntries(dir string) ([]string, error) {
	f, err := openPublicDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxAdjacentEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > maxAdjacentEntries {
		return nil, ErrConfiguration
	}
	return names, nil
}

func adjacentBootstrapID(name string) string {
	if !strings.HasPrefix(name, adjacentBootstrapPrefix) || !strings.HasSuffix(name, ".json") {
		return ""
	}
	id := strings.TrimSuffix(strings.TrimPrefix(name, "tracebolt-bootstrap-"), ".json")
	if len(id) != len("invite_")+32 {
		return ""
	}
	for _, c := range id[len("invite_"):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}

func (w *wizard) selectAdjacentBootstrap(executable func() (string, error), list func(string) ([]string, error), read func(string) ([]byte, error)) bool {
	if w.flow.page != pageInput || w.flow.busy || w.flow.attempted || len(w.flow.bootstrap) != 0 {
		return false
	}
	exe, err := executable()
	if err != nil || !filepath.IsAbs(exe) {
		return false
	}
	dir := filepath.Dir(exe)
	names, err := list(dir)
	if err != nil || len(names) > maxAdjacentEntries {
		return false
	}
	name, id := "", ""
	for _, candidate := range names {
		if candidateID := adjacentBootstrapID(candidate); candidateID != "" {
			if name != "" {
				return false
			}
			name, id = candidate, candidateID
		}
	}
	if name == "" {
		return false
	}
	data, err := read(filepath.Join(dir, name))
	if err != nil {
		return false
	}
	preview, err := w.hooks.Preview(append([]byte(nil), data...))
	var bootstrap struct {
		InvitationID string `json:"invitationId"`
	}
	if err != nil || json.Unmarshal(data, &bootstrap) != nil || bootstrap.InvitationID != id || !previewAllowed(w.config, preview) || w.flow.selectBootstrap(data, preview) != nil {
		return false
	}
	w.fileName = name + " (automatically selected)"
	return true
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
			w.paintFileSurface(wp)
			return r
		case wmCtlColorStatic:
			// STATIC labels and read-only EDITs use the active Windows palette,
			// not a fixed light theme. Refresh the colors on every paint so
			// switching to a contrast theme doesn't leave mismatched text.
			fg, bg := uintptr(colorWindowText), uintptr(colorWindow)
			if lp != 0 && lp == w.controls[idSelectedFile] {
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

// Draw decoration only, behind the native file-picker and accessible status.
// Theme brushes are system-owned, read on each paint, and need no cleanup.
// If a paint/measurement fails the standard window and controls still work.
func (w *wizard) paintFileSurface(dc uintptr) {
	if dc == 0 || w.flow.page != pageInput || w.controls[idChoose] == 0 {
		return
	}
	var client rect
	if ok, _, _ := getClientRect.Call(w.window, uintptr(unsafe.Pointer(&client))); ok == 0 {
		return
	}
	l, ok := layoutForClient(int(client.Right-client.Left), int(client.Bottom-client.Top), w.dpi, pageInput, false)
	if !ok {
		return
	}
	choose, file := l[idChoose], l[idSelectedFile]
	pad := scale(8, w.dpi)
	card := rect{int32(choose.X - pad), int32(choose.Y - pad),
		int32(file.X + file.Width + pad), int32(choose.Y + choose.Height + pad)}
	face, _, _ := getSysColorBrush.Call(colorButtonFace)
	fillRect.Call(dc, uintptr(unsafe.Pointer(&card)), face)
	card.Right = card.Left + int32(scale(3, w.dpi))
	accent, _, _ := getSysColorBrush.Call(colorHighlight)
	fillRect.Call(dc, uintptr(unsafe.Pointer(&card)), accent)
}

func (w *wizard) control(class, title string, style uintptr, id int, perPage bool) uintptr {
	h, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(title))),
		style|wsChild|wsVisible, 0, 0, 1, 1,
		w.window, uintptr(id), w.instance, 0)
	if h != 0 {
		sendMessage.Call(h, wmSetFont, w.fontForControl(id), 1)
		if id != 0 {
			w.controls[id] = h
		}
		if perPage {
			w.pageControls = append(w.pageControls, h)
		}
	}
	return h
}

func (w *wizard) makeCommonControls() bool {
	step := w.control("STATIC", "", ssNoPrefix, idStep, false)
	w.heading = w.control("STATIC", "", ssNoPrefix, idHeading, false)
	packageDetails := w.control("BUTTON", "&Package details", wsTabStop, idProvenance, false)
	divider := w.control("STATIC", "", ssEtchedHorz, idDivider, false)
	w.note = w.control("STATIC", "", ssNoPrefix, idNote, false)
	back := w.control("BUTTON", "&Back", wsTabStop, idBack, false)
	next := w.control("BUTTON", "&Review", wsTabStop|1, idNext, false)
	cancel := w.control("BUTTON", "&Cancel", wsTabStop, idCancel, false)
	return step != 0 && w.heading != 0 && packageDetails != 0 && divider != 0 && w.note != 0 && back != 0 && next != 0 && cancel != 0
}

func (w *wizard) focusInput() {
	if len(w.flow.bootstrap) == 0 {
		setFocus.Call(w.controls[idChoose])
	} else {
		setFocus.Call(w.controls[idNext])
	}
}

func (w *wizard) selectedFileText() string {
	if w.fileName == "" {
		return "No file selected"
	}
	return "Ready: " + w.fileName
}

func (w *wizard) chooseLabel() string {
	if len(w.flow.bootstrap) == 0 {
		return "Choose &file…"
	}
	return "Change &file…"
}

func (w *wizard) render() bool {
	for _, h := range w.pageControls {
		destroyWindow.Call(h)
	}
	w.pageControls = nil
	for _, id := range []int{idChoose, idUninstall, idScope, idService, idIdentity, idCompared, idHTTPRisk, idAutomaticRenewal, idReadAdmin, idDetails, idSelectedFile, idReviewText, idOperationText, idInputText} {
		delete(w.controls, id)
	}
	visible(w.controls[idBack], w.flow.page == pageReview)
	visible(w.controls[idNext], w.flow.page != pageOperation)
	visible(w.controls[idProvenance], w.flow.page != pageOperation)
	enable(w.controls[idBack], w.flow.page == pageReview)
	enable(w.controls[idNext], false)
	enable(w.controls[idCancel], true)
	setText(w.controls[idCancel], "&Cancel")
	var tabOrder []int
	switch w.flow.page {
	case pageInput:
		setText(w.controls[idStep], "STEP 1 OF 3   ·   PREVIEW")
		setText(w.heading, "Connect this PC")
		setText(w.controls[idNext], "&Review")
		if w.control("STATIC", "Choose the public JSON file from your Tracebolt manager. Keep the secret invitation separate.", ssNoPrefix, idInputText, true) == 0 {
			return false
		}
		if w.flow.readAdmin && w.control("STATIC", "Read admin  ·  21 read scopes", ssNoPrefix, idReadAdmin, true) == 0 {
			return false
		}
		w.selected = w.control("STATIC", w.selectedFileText(), ssNoPrefix|ssEndEllipsis|ssCenterImage, idSelectedFile, true)
		choose := w.control("BUTTON", w.chooseLabel(), wsTabStop, idChoose, true)
		uninstall := w.control("BUTTON", "Remove &service…", wsTabStop, idUninstall, true)
		if w.selected == 0 || choose == 0 || uninstall == 0 {
			return false
		}
		setText(w.note, "Installation and restart on Windows are not yet verified.")
		tabOrder = []int{idChoose, idNext, idCancel, idProvenance, idUninstall}
	case pageReview:
		setText(w.controls[idStep], "STEP 2 OF 3   ·   PREVIEW")
		setText(w.heading, "Review and approve")
		setText(w.controls[idNext], "&Install")
		w.content = w.control("EDIT", reviewScreenText(w.config, w.flow.trust, w.flow.readAdmin, w.flow.details), esMultiline|esReadOnly|esAutoVScroll|wsVScroll|wsTabStop|wsBorder, idReviewText, true)
		scopeText := "Allow the five read scopes and data access described above."
		if w.flow.readAdmin {
			scopeText = "Allow all 21 read scopes, including personal data and event messages that may contain credentials or secrets."
			if w.control("BUTTON", "Scope &details", wsTabStop, idDetails, true) == 0 {
				return false
			}
		}
		checks := []struct {
			id   int
			text string
		}{
			{idScope, scopeText},
			{idService, "Allow a LocalService Windows service to start automatically after activation and scope verification."},
			{idIdentity, "Store a protected, persistent device identity on this PC."},
			{idCompared, "I independently verified the manager ID, both origins, and every full trust fingerprint."},
		}
		if w.flow.trust.HTTPTest {
			checks = append(checks, struct {
				id   int
				text string
			}{idHTTPRisk, "Accept this HTTP test: the invitation and telemetry travel in plaintext, and manager replies can be forged."})
		}
		if w.flow.trust.AutomaticRenewal {
			checks = append(checks, struct {
				id   int
				text string
			}{idAutomaticRenewal, "Allow seven-day certificate renewals for this identity and key until revocation or issuer/scope expiry."})
		}
		tabOrder = []int{idReviewText, idDetails}
		for _, c := range checks {
			h := w.control("BUTTON", c.text, bsAutoCheckbox|bsMultiline|wsTabStop, c.id, true)
			if h == 0 {
				return false
			}
			sendMessage.Call(h, bmSetCheck, 0, 0)
			tabOrder = append(tabOrder, c.id)
		}
		if w.content == 0 {
			return false
		}
		tabOrder = append(tabOrder, idNext, idBack, idCancel, idProvenance)
		setText(w.note, "Install opens a private invitation prompt. You’ll also approve the device in your manager.")
	case pageOperation:
		setText(w.controls[idStep], "STEP 3 OF 3   ·   PREVIEW")
		setText(w.heading, "Connecting this PC")
		setText(w.note, "Keep both windows open. Cancel requests a stop. Completed work is retained.")
		if w.flow.operation == opUninstall {
			setText(w.controls[idStep], "SERVICE REMOVAL   ·   PREVIEW")
			setText(w.heading, "Removing the service")
			setText(w.note, "Files, identity and grants stay on this PC.")
		}
		w.content = w.control("EDIT", w.progress, esMultiline|esReadOnly|esAutoVScroll|wsVScroll|wsTabStop, idOperationText, true)
		if w.content == 0 {
			return false
		}
		tabOrder = []int{idOperationText, idCancel}
	}
	if !w.orderTabStops(tabOrder) || !w.applyLayout() {
		return false
	}
	invalidateRect.Call(w.window, 0, 1)
	return true
}

// IsDialogMessage follows child Z order. Page controls are rebuilt between
// steps, so creation order alone would tab from Choose directly to Remove.
func (w *wizard) orderTabStops(ids []int) bool {
	const keepGeometryAndFocus = 0x0001 | 0x0002 | 0x0010 // NOSIZE | NOMOVE | NOACTIVATE
	for i := len(ids) - 1; i >= 0; i-- {
		if h := w.controls[ids[i]]; h != 0 {
			if ok, _, _ := setWindowPos.Call(h, 0, 0, 0, 0, 0, keepGeometryAndFocus); ok == 0 {
				return false
			}
		}
	}
	return true
}

func (w *wizard) command(id int) {
	// Also reject synthetic/queued WM_COMMAND messages for disabled controls.
	// A geometry failure must not permit a hook or consent change through them.
	if w.flow.choosing || w.showingDialog || (!w.layoutOK && id != idCancel) {
		return
	}
	switch id {
	case idProvenance:
		if w.flow.page == pageOperation || w.flow.attempted || w.flow.busy {
			return
		}
		w.dialog("Package details", provenance(w.config), 0)
	case idCancel:
		w.close()
	case idBack:
		if w.flow.back() {
			w.renderOrClose()
			w.focusInput()
		}
	case idChoose:
		if !w.flow.beginChoosing() {
			return
		}
		path, canceled, err := chooseFile(w.window)
		replacing := w.flow.finishChoosing(!canceled && err == nil && w.layoutOK)
		if canceled {
			if len(w.flow.bootstrap) == 0 {
				setText(w.note, "Different Downloads folder after UAC? Enter the full local path in the file picker.")
			}
			return
		}
		if err != nil {
			w.alert("The file chooser could not open. No installation was started.")
			return
		}
		if !replacing {
			return
		}
		w.fileName = ""
		setText(w.selected, w.selectedFileText())
		setText(w.controls[idChoose], w.chooseLabel())
		enable(w.controls[idNext], false)
		data, err := readPublicBootstrap(path)
		if err != nil {
			w.alert(publicFileHint(err))
			return
		}
		preview, err := w.hooks.Preview(append([]byte(nil), data...))
		if err != nil || !previewAllowed(w.config, preview) || w.flow.selectBootstrap(data, preview) != nil {
			w.alert("This is not a supported public setup file. Choose the public JSON from your Tracebolt manager, not an invitation or private key. Nothing was installed.")
			return
		}
		w.fileName = filepath.Base(path)
		setText(w.selected, w.selectedFileText())
		setText(w.controls[idChoose], w.chooseLabel())
		w.updateActions()
		setFocus.Call(w.controls[idNext])
	case idDetails:
		if w.flow.toggleDetails() {
			setText(w.content, reviewScreenText(w.config, w.flow.trust, w.flow.readAdmin, w.flow.details))
			label := "Scope &details"
			if w.flow.details {
				label = "Scope &summary"
			}
			setText(w.controls[idDetails], label)
		}
	case idScope, idService, idIdentity, idCompared, idHTTPRisk, idAutomaticRenewal:
		if w.flow.page != pageReview || w.flow.busy || w.flow.attempted {
			return
		}
		w.flow.scope = checked(w.controls[idScope])
		w.flow.service = checked(w.controls[idService])
		w.flow.identity = checked(w.controls[idIdentity])
		w.flow.compared = checked(w.controls[idCompared])
		w.flow.httpAcknowledged = w.flow.trust.HTTPTest && checked(w.controls[idHTTPRisk])
		w.flow.renewalAcknowledged = w.flow.trust.AutomaticRenewal && checked(w.controls[idAutomaticRenewal])
		w.updateActions()
	case idNext:
		if !w.layoutOK {
			return
		}
		if w.flow.page == pageInput {
			if w.flow.next() {
				w.renderOrClose()
				setFocus.Call(w.content)
			}
		} else if w.flow.canInstall() {
			w.start(opInstall, false)
		}
	case idUninstall:
		if w.flow.busy || w.flow.attempted || w.flow.page != pageInput {
			return
		}
		body := "Remove the owned Tracebolt Windows service?\r\n\r\nThis may stop the service and removes its service registration. Installed files, persistent device identity, grants and setup state are retained. It does not revoke the identity in the manager.\r\n\r\nNo files or identity are deleted. A later fresh installation may still be blocked by the retained state. This action is separate from installation consent."
		answer := w.dialog("Confirm service-only uninstall", body, 0x00000004|0x00000030|0x00000100) // YESNO, warning, default No
		if answer == 6 {
			w.start(opUninstall, true)
		}
	}
}

func (w *wizard) renderOrClose() {
	if !w.render() {
		w.flow.result = ErrUI
		w.close()
	}
}

func (w *wizard) start(kind operation, confirmed bool) {
	if !w.layoutOK {
		return
	}
	httpApproved := w.flow.httpApproved()
	renewalApproved := w.flow.canInstall() && w.flow.renewalAcknowledged
	if kind == opInstall && w.flow.trust.AutomaticRenewal && ((!w.flow.readAdmin && w.hooks.InstallRenewable == nil) || (w.flow.readAdmin && w.hooks.InstallReadAdminRenewable == nil)) {
		return
	}
	readAdmin := w.flow.readAdmin
	if kind == opInstall && readAdmin && !readAdminAvailable(w.config, w.hooks) {
		return
	}
	if !w.flow.begin(kind, confirmed) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel, w.done = cancel, make(chan error, 1)
	w.progress = "Starting the confirmed operation..."
	// Render before starting a privileged operation. UI creation failure is
	// inert, with no hook invocation and no claim that setup was attempted.
	if !w.render() {
		cancel()
		w.flow.complete(ErrUI)
		w.flow.result = ErrUI
		w.close()
		return
	}
	// Timer polling is a completion safety net if PostMessage cannot enqueue an
	// update. Starting it before the hook makes a timer failure nonmutating.
	if timer, _, _ := setTimer.Call(w.window, operationTimer, 250, 0); timer == 0 {
		cancel()
		w.flow.complete(ErrUI)
		w.flow.result = ErrUI
		w.close()
		return
	}
	setFocus.Call(w.controls[idCancel])
	data := append([]byte(nil), w.flow.bootstrap...)
	go func() {
		var err error
		if kind == opInstall {
			if renewalApproved && readAdmin {
				err = w.hooks.InstallReadAdminRenewable(ctx, data, renewalApproved, w.reportProgress)
			} else if renewalApproved {
				err = w.hooks.InstallRenewable(ctx, data, renewalApproved, w.reportProgress)
			} else if readAdmin {
				err = w.hooks.InstallReadAdmin(ctx, data, httpApproved, w.reportProgress)
			} else {
				err = w.hooks.Install(ctx, data, httpApproved, w.reportProgress)
			}
		} else {
			err = w.hooks.Uninstall(ctx, w.reportProgress)
		}
		cancel()
		w.done <- err
		postMessage.Call(w.window, wmUpdate, 0, 0)
	}()
}

func (w *wizard) reportProgress(status string) {
	if !publicLine(status, 512) {
		return
	}
	w.progressMu.Lock()
	w.latestProgress = status
	w.progressMu.Unlock()
	postMessage.Call(w.window, wmUpdate, 0, 0)
}

func (w *wizard) receiveUpdates() {
	if !w.flow.busy {
		return
	}
	w.progressMu.Lock()
	latest := w.latestProgress
	w.progressMu.Unlock()
	if latest != "" {
		w.progress = latest
	}
	select {
	case err := <-w.done:
		killTimer.Call(w.window, operationTimer)
		// Receiving completion synchronizes with every earlier progress write.
		// Refresh after that receive so a final diagnostic cannot be lost.
		w.progressMu.Lock()
		latest = w.latestProgress
		w.progressMu.Unlock()
		if latest != "" {
			w.progress = latest
		}
		w.flow.complete(err)
		if err != nil {
			setText(w.heading, "Setup needs attention")
			w.progress += "\r\n\r\n" + interruptedMessage
		} else if w.flow.operation == opInstall {
			setText(w.heading, "Service start requested")
			w.progress += "\r\n\r\n" + installCompleted
		} else {
			setText(w.heading, "Service removed")
			w.progress += "\r\n\r\n" + uninstallCompleted
		}
		setText(w.controls[idCancel], "&Close")
		enable(w.controls[idCancel], true)
		setText(w.note, w.flow.finishedNote())
		setFocus.Call(w.controls[idCancel])
	default:
	}
	setText(w.content, w.progress)
}

func (w *wizard) close() {
	if w.flow.requestClose() {
		destroyWindow.Call(w.window)
		return
	}
	w.stopWorker()
}

func (w *wizard) stopWorker() {
	w.cancel()
	setText(w.note, w.flow.stoppingNote())
	setText(w.controls[idCancel], "Stopping...")
	enable(w.controls[idCancel], false)
}

// Native message boxes pump messages. No queued owner action may submit
// installation, change consent, or start removal while a dialog is open.
func (w *wizard) dialog(title, body string, flags uintptr) uintptr {
	w.showingDialog = true
	defer func() { w.showingDialog = false }()
	answer, _, _ := messageBox.Call(w.window, uintptr(unsafe.Pointer(utf16(body))), uintptr(unsafe.Pointer(utf16(title))), flags)
	return answer
}
func (w *wizard) alert(s string) { w.dialog("Tracebolt Setup", s, 0x30) }

func setText(h uintptr, s string) {
	if h != 0 {
		setWindowText.Call(h, uintptr(unsafe.Pointer(utf16(s))))
	}
}
func visible(h uintptr, on bool) {
	if h != 0 {
		var cmd uintptr // SW_HIDE
		if on {
			cmd = 5 // SW_SHOW (child window)
		}
		showWindow.Call(h, cmd)
	}
}
func enable(h uintptr, on bool) {
	var v uintptr
	if on {
		v = 1
	}
	if h != 0 {
		enableWindow.Call(h, v)
	}
}
func checked(h uintptr) bool { n, _, _ := sendMessage.Call(h, bmGetCheck, 0, 0); return n == 1 }

func chooseFile(owner uintptr) (path string, canceled bool, err error) {
	buf := make([]uint16, 32768)
	// StringToUTF16 rejects embedded NUL; a common-dialog filter deliberately
	// uses them, so construct its UTF-16 sequence directly from fixed ASCII.
	filter := make([]uint16, 0, 80)
	for _, r := range "Public bootstrap JSON (*.json)\x00*.json\x00All files (*.*)\x00*.*\x00\x00" {
		filter = append(filter, uint16(r))
	}
	of := openFileName{Owner: owner, Filter: &filter[0], FilterIndex: 1, File: &buf[0], MaxFile: uint32(len(buf)),
		Title: utf16("Choose public bootstrap only (never the invitation)"),
		Flags: 0x00080000 | 0x00001000 | 0x00000800 | 0x00000004 | 0x00000008 | 0x02000000 | 0x00100000 | 0x00020000}
	of.Size = uint32(unsafe.Sizeof(of))
	ok, _, _ := getOpenFileName.Call(uintptr(unsafe.Pointer(&of)))
	runtime.KeepAlive(filter)
	runtime.KeepAlive(buf)
	if ok == 0 {
		code, _, _ := commDlgExtendedError.Call()
		if code == 0 {
			return "", true, nil
		}
		return "", false, ErrUI
	}
	return windows.UTF16ToString(buf), false, nil
}

func isPublicFileBusy(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func validPublicPath(path string) bool {
	// Drive-qualified local paths only: no UNC, device names, relative paths,
	// alternate streams, or namespace prefixes. Do this before os.Lstat.
	if len(path) < 4 || !((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) ||
		path[1] != ':' || path[2] != '\\' || strings.ContainsAny(path[2:], ":/\x00") || filepath.Clean(path) != path {
		return false
	}
	root := utf16(path[:3])
	drive, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(root)))
	return drive == 2 || drive == 3 // removable or fixed local disk, never mapped network
}

func openPublicFile(path string) (*os.File, error) {
	return openPublicPath(path, false)
}

func openPublicDirectory(path string) (*os.File, error) {
	return openPublicPath(path, true)
}

func openPublicPath(path string, directory bool) (*os.File, error) {
	if !validPublicPath(path) {
		return nil, ErrConfiguration
	}
	// Hold every ancestor against rename while opening the final file and
	// reject reparse points at every level, before traversing them. This avoids
	// following a local junction into a network share or a replaced directory.
	var ancestors []windows.Handle
	defer func() {
		for _, h := range ancestors {
			windows.CloseHandle(h)
		}
	}()
	parts := strings.Split(path[3:], "\\")
	current := path[:3]
	for i, part := range parts {
		if i > 0 {
			current += "\\"
		}
		current += part
		access := uint32(windows.FILE_READ_ATTRIBUTES)
		share := uint32(windows.FILE_SHARE_READ)
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS)
		if i == len(parts)-1 {
			access = windows.GENERIC_READ
			share = windows.FILE_SHARE_READ
		}
		h, e := windows.CreateFile(utf16(current), access, share, nil, windows.OPEN_EXISTING, flags, 0)
		if e != nil {
			return nil, publicFileError(e)
		}
		var info windows.ByHandleFileInformation
		e = windows.GetFileInformationByHandle(h, &info)
		if e != nil {
			windows.CloseHandle(h)
			return nil, publicFileError(e)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			windows.CloseHandle(h)
			return nil, ErrConfiguration
		}
		if i == len(parts)-1 {
			kind, e := windows.GetFileType(h)
			isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			if e != nil || kind != windows.FILE_TYPE_DISK || isDirectory != directory {
				windows.CloseHandle(h)
				return nil, ErrConfiguration
			}
			return os.NewFile(uintptr(h), path), nil
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			windows.CloseHandle(h)
			return nil, ErrConfiguration
		}
		ancestors = append(ancestors, h)
	}
	return nil, ErrConfiguration
}
