package windowsservice

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ObservationWorkerEnvironment supplies the system variables that Windows
// uses to expand its known-folder paths. The worker resolves and verifies its
// own protected layout. It receives no ambient environment or credentials.
func ObservationWorkerEnvironment() ([]string, error) {
	root, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, err
	}
	layout, err := ResolveLayout()
	if err != nil {
		return nil, err
	}
	drive := filepath.VolumeName(root)
	if !filepath.IsAbs(root) || len(drive) != 2 || drive[1] != ':' {
		return nil, ErrUnsafePath
	}
	for _, path := range []string{root, layout.ProgramFiles, layout.ProgramData} {
		if len(path) > 32767 || strings.ContainsAny(path, "\x00\r\n=%") {
			return nil, ErrUnsafePath
		}
	}
	return []string{
		"SystemRoot=" + root,
		"SystemDrive=" + drive,
		"ProgramFiles=" + layout.ProgramFiles,
		"ProgramData=" + layout.ProgramData,
		"ALLUSERSPROFILE=" + layout.ProgramData,
	}, nil
}
