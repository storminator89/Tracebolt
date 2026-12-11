//go:build windows

package windowssetupui

import (
	"unsafe"
)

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
		if w.control("STATIC", "Choose the file from Tracebolt → Devices → Windows. Check the filename, then select Review.", ssNoPrefix, idInputText, true) == 0 {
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
		if w.flow.trust.AutomaticPairing {
			setText(w.note, "No token needed. After Install, compare this PC with the dashboard.")
		} else {
			setText(w.note, "Enter your invitation in the private prompt after Install. Then approve this PC in Tracebolt.")
		}
	case pageOperation:
		setText(w.controls[idStep], "STEP 3 OF 3   ·   PREVIEW")
		setText(w.heading, "Connecting this PC")
		if w.flow.trust.AutomaticPairing {
			setText(w.note, "Keep Setup open until approval finishes. Cancel keeps changes already made.")
		} else {
			setText(w.note, "Keep both windows open. Cancel requests a stop. Completed work is retained.")
		}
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

func (w *wizard) renderOrClose() {
	if !w.render() {
		w.flow.result = ErrUI
		w.close()
	}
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
