package windowssetupui

// Control IDs remain stable for native accessibility and the approval-gated
// acceptance driver. Layout is pure geometry and never changes consent state.
const (
	idNext              = 1
	idCancel            = 2
	idBack              = 101
	idChoose            = 102
	idUninstall         = 103
	idScope             = 104
	idService           = 105
	idIdentity          = 106
	idCompared          = 107
	idHTTPRisk          = 108
	idReadAdmin         = 109
	idDetails           = 110
	idAutomaticRenewal  = 111
	idHeading           = 200
	idProvenance        = 201
	idNote              = 202
	idSelectedFile      = 203
	idReviewText        = 204
	idOperationText     = 205
	idInputText         = 206
	idStep              = 207
	idDivider           = 208
	minimumClientWidth  = 600
	minimumClientHeight = 440
)

type box struct{ X, Y, Width, Height int }

// changeLayout gates every display/DPI change before any fallible Win32 work.
// The callbacks keep failure and cooperative-cancellation ordering testable
// without creating a window or invoking an installation hook.
func changeLayout(setReady func(bool), prepare, place func() bool, unavailable func()) {
	setReady(false)
	if !prepare() || !place() {
		unavailable()
		return
	}
	setReady(true)
}

func scale(value, dpi int) int   { return (value*dpi + 48) / 96 }
func scaleUp(value, dpi int) int { return (value*dpi + 95) / 96 }

// fitWindow includes the actual DPI-specific nonclient frame in both its
// minimum and preferred sizes. A too-small desktop fails before any hook runs;
// it never opens a window with unreachable consent or footer buttons.
func fitWindow(work box, dpi, frameWidth, frameHeight int) (box, bool) {
	if dpi < 96 || dpi > 768 || frameWidth < 0 || frameHeight < 0 ||
		work.Width < scaleUp(minimumClientWidth, dpi)+frameWidth ||
		work.Height < scaleUp(minimumClientHeight, dpi)+frameHeight {
		return box{}, false
	}
	// The first screen is a file choice, not a document viewer. Start with a
	// compact sheet; preserve the operator's window size as they advance.
	width := min(scale(720, dpi)+frameWidth, work.Width)
	height := min(scale(464, dpi)+frameHeight, work.Height)
	return box{work.X + (work.Width-width)/2, work.Y + (work.Height-height)/2, width, height}, true
}

func clampWindow(desired, work box, dpi, frameWidth, frameHeight int) (box, bool) {
	if _, ok := fitWindow(work, dpi, frameWidth, frameHeight); !ok {
		return box{}, false
	}
	width := max(scaleUp(minimumClientWidth, dpi)+frameWidth, min(desired.Width, work.Width))
	height := max(scaleUp(minimumClientHeight, dpi)+frameHeight, min(desired.Height, work.Height))
	x := max(work.X, min(desired.X, work.X+work.Width-width))
	y := max(work.Y, min(desired.Y, work.Y+work.Height-height))
	return box{x, y, width, height}, true
}

// layoutForClient takes physical pixels at the window's current DPI. Text areas
// surrender space first and scroll; consent, status note and navigation never
// leave the client area. At the minimum 600x440-DIP client, HTTP review still has
// at least a 64-DIP scroll viewport and five multiline checkbox rows.
func layoutForClient(width, height, dpi int, p page, httpTest bool, automaticRenewal ...bool) (map[int]box, bool) {
	if len(automaticRenewal) > 1 || len(automaticRenewal) == 1 && automaticRenewal[0] && httpTest {
		return nil, false
	}
	if dpi < 96 || dpi > 768 {
		return nil, false
	}
	w, h := width*96/dpi, height*96/dpi
	if w < minimumClientWidth || h < minimumClientHeight {
		return nil, false
	}
	// One centered reading rail prevents very long lines on wide monitors.
	// All header, body and footer controls share its two edges.
	inset := 16
	if w >= 680 {
		inset = 28
	}
	contentWidth := min(848, w-2*inset)
	left := (w - contentWidth) / 2
	right := left + contentWidth
	top := 10 + min(12, (h-minimumClientHeight)/8)
	const gap, actionHeight = 8, 34
	buttonsY := h - top - actionHeight
	noteY := buttonsY - gap - 34
	bodyTop := top + 78
	bodyBottom := noteY - gap
	l := map[int]box{
		idStep:       {left + 40, top + 5, contentWidth - 188, 20},
		idProvenance: {right - 132, top, 132, 30},
		idHeading:    {left, top + 40, contentWidth, 34},
		idDivider:    {left, noteY - 5, contentWidth, 2},
		idNote:       {left, noteY, contentWidth, 34},
		idCancel:     {right - 100, buttonsY, 100, actionHeight},
		idNext:       {right - 100 - gap - 104, buttonsY, 104, actionHeight},
		idBack:       {right - 100 - 2*gap - 104 - 88, buttonsY, 88, actionHeight},
	}
	switch p {
	case pageInput:
		// The chooser is adjacent to its instruction and filename, not pinned
		// to the bottom of the window. Extra height never stretches the copy.
		// Use the spare height here to separate the title from the step bar.
		l[idHeading] = box{left, top + 52, contentWidth, 34}
		bodyTop += 12
		l[idInputText] = box{left, bodyTop, contentWidth, 22}
		fileY := bodyTop + 22 + 16
		l[idChoose] = box{left, fileY, 144, 38}
		l[idSelectedFile] = box{left + 144 + 12, fileY + 2, contentWidth - 144 - 12, 34}
		l[idReadAdmin] = box{left + 16, fileY + 38 + 30, contentWidth - 32, 22}
		l[idUninstall] = box{left, buttonsY, 164, actionHeight}
	case pageReview:
		l[idDetails] = box{left, buttonsY, 164, actionHeight}
		ids := []int{idScope, idService, idIdentity, idCompared}
		if httpTest {
			ids = append(ids, idHTTPRisk)
		}
		if len(automaticRenewal) == 1 && automaticRenewal[0] {
			ids = append(ids, idAutomaticRenewal)
		}
		// Reserve a third line for the longest (Read admin) approval on narrow
		// windows. Only the disclosure scrolls, never the consent actions.
		scopeHeight := 34
		if contentWidth < 660 {
			scopeHeight = 50
		}
		const checkHeight, checkGap = 32, 2
		checkTop := bodyBottom - scopeHeight - (len(ids)-1)*(checkHeight+checkGap)
		l[idReviewText] = box{left, bodyTop, contentWidth, checkTop - gap - bodyTop}
		y := checkTop
		for i, id := range ids {
			height := checkHeight
			if i == 0 {
				height = scopeHeight
			}
			l[id] = box{left, y, contentWidth, height}
			y += height + checkGap
		}
	case pageOperation:
		l[idOperationText] = box{left, bodyTop, contentWidth, bodyBottom - bodyTop}
	default:
		return nil, false
	}
	for id, b := range l {
		x, y := scale(b.X, dpi), scale(b.Y, dpi)
		l[id] = box{x, y, scale(b.X+b.Width, dpi) - x, scale(b.Y+b.Height, dpi) - y}
	}
	return l, true
}
