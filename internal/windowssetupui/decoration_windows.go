//go:build windows

package windowssetupui

import "unsafe"

var (
	systemParametersInfo = user32.NewProc("SystemParametersInfoW")
	getStockObject       = gdi32.NewProc("GetStockObject")
	setDCBrushColor      = gdi32.NewProc("SetDCBrushColor")
	createPolygonRgn     = gdi32.NewProc("CreatePolygonRgn")
	fillRgn              = gdi32.NewProc("FillRgn")
)

// COLORREF is 0x00bbggrr. Only the decorative masthead has custom colors.
// Windows owns all controls, keyboard focus, text rendering and contrast mode.
const (
	navy               = 0x341b10
	blue               = 0xff6732
	ice                = 0xfff384
	white              = 0xffffff
	faint              = 0xefe6dd
	colorHighlightText = 14
)

func systemContrast() bool {
	const spiGetHighContrast = 0x0042
	var c struct {
		size, flags uint32
		scheme      uintptr
	}
	c.size = uint32(unsafe.Sizeof(c))
	ok, _, _ := systemParametersInfo.Call(spiGetHighContrast, uintptr(c.size), uintptr(unsafe.Pointer(&c)), 0)
	return ok == 0 || c.flags&1 != 0
}

// DC_BRUSH is a stock object. Its color belongs to the supplied device
// context and must be set immediately before each use. Never delete it.
func paintBrush(dc, color uintptr) uintptr {
	const dcBrush = 18
	brush, _, _ := getStockObject.Call(dcBrush)
	if brush == 0 {
		return 0
	}
	previous, _, _ := setDCBrushColor.Call(dc, color)
	if uint32(previous) == 0xffffffff {
		return 0
	}
	return brush
}

func headerLabel(dc uintptr) uintptr {
	if !systemContrast() {
		if brush := paintBrush(dc, navy); brush != 0 {
			setTextColor.Call(dc, white)
			setBkColor.Call(dc, navy)
			return brush
		}
	}
	fg, _, _ := getSysColor.Call(colorHighlightText)
	bg, _, _ := getSysColor.Call(colorHighlight)
	setTextColor.Call(dc, fg)
	setBkColor.Call(dc, bg)
	brush, _, _ := getSysColorBrush.Call(colorHighlight)
	return brush
}

func fillBox(dc uintptr, b box, brush uintptr) {
	if brush == 0 || b.Width <= 0 || b.Height <= 0 {
		return
	}
	r := rect{int32(b.X), int32(b.Y), int32(b.X + b.Width), int32(b.Y + b.Height)}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), brush)
}

// Map the dashboard's two lightning-bolt paths from its 40-unit viewBox.
func paintBolt(dc uintptr, b box) {
	fillBox(dc, b, paintBrush(dc, blue))
	path := func(color uintptr, vertices ...point) {
		for i, v := range vertices {
			vertices[i] = point{int32(b.X) + (v.X*int32(b.Width)+20)/40, int32(b.Y) + (v.Y*int32(b.Height)+20)/40}
		}
		region, _, _ := createPolygonRgn.Call(uintptr(unsafe.Pointer(&vertices[0])), uintptr(len(vertices)), 1)
		if region != 0 {
			if brush := paintBrush(dc, color); brush != 0 {
				fillRgn.Call(dc, region, brush)
			}
			deleteObject.Call(region)
		}
	}
	path(white, point{7, 11}, point{33, 6}, point{20, 21}, point{8, 21}, point{17, 14})
	path(ice, point{20, 18}, point{32, 18}, point{11, 35}, point{18, 23}, point{8, 23})
}

func (w *wizard) paintSetup(dc uintptr) {
	if dc == 0 || w.controls[idStep] == 0 {
		return
	}
	var client rect
	if ok, _, _ := getClientRect.Call(w.window, uintptr(unsafe.Pointer(&client))); ok == 0 {
		return
	}
	width := int(client.Right - client.Left)
	l, ok := layoutForClient(width, int(client.Bottom-client.Top), w.dpi, w.flow.page, w.flow.trust.HTTPTest, w.flow.trust.AutomaticRenewal)
	if !ok {
		return
	}
	d := decoration(l, width, w.dpi, w.flow.page, w.flow.operation == opUninstall && w.flow.page == pageOperation)
	highlight, _, _ := getSysColorBrush.Call(colorHighlight)
	face, _, _ := getSysColorBrush.Call(colorButtonFace)
	if systemContrast() {
		fillBox(dc, d.header, highlight)
	} else {
		fillBox(dc, d.header, paintBrush(dc, navy))
		paintBolt(dc, d.logo)
		for i, stage := range d.steps {
			color := uintptr(faint)
			if i == d.active {
				color = blue
			}
			fillBox(dc, stage, paintBrush(dc, color))
		}
	}
	card := func(b box) {
		fillBox(dc, b, face)
		b.Width = scale(3, w.dpi)
		fillBox(dc, b, highlight)
	}
	if w.flow.page == pageInput && w.controls[idChoose] != 0 {
		card(d.file)
		if w.controls[idReadAdmin] != 0 {
			card(d.profile)
		}
	}
}
