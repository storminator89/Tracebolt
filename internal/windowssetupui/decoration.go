package windowssetupui

// All geometry is in physical pixels, taken from the same layout as the
// native controls. The strip marks the current page, never install success.
type setupDecoration struct {
	header, logo, file, profile box
	steps                       [3]box
	active                      int
}

func decoration(l map[int]box, width, dpi int, current page, removing bool) setupDecoration {
	details := l[idProvenance]
	edge := details.Y + details.Height + scale(2, dpi)
	d := setupDecoration{
		header: box{0, 0, width, edge},
		logo:   box{l[idHeading].X, details.Y, details.Height, details.Height},
		active: -1,
	}
	if !removing {
		d.active = int(current)
		gap := scale(2, dpi)
		for i := range d.steps {
			x := i * width / 3
			end := (i + 1) * width / 3
			if i < 2 {
				end -= gap
			}
			d.steps[i] = box{x, edge, end - x, scale(3, dpi)}
		}
	}
	if current == pageInput {
		choose, status := l[idChoose], l[idSelectedFile]
		pad := scale(8, dpi)
		d.file = box{choose.X - pad, choose.Y - pad, status.X + status.Width - choose.X + pad*2, choose.Height + pad*2}
		profile := l[idReadAdmin]
		d.profile = box{d.file.X, profile.Y - pad, d.file.Width, profile.Height + pad*2}
	}
	return d
}
