//go:build windows

package windowssetupui

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	adjacentBootstrapPrefix = "tracebolt-bootstrap-invite_"
	maxAdjacentEntries      = 4096
)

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
	name := selectAdjacent(&w.flow, w.config, w.hooks, executable, list, read)
	if name == "" {
		return false
	}
	w.fileName = name + " (automatically selected)"
	return true
}

func selectAdjacentSession(s *Session) bool {
	return selectAdjacent(&s.flow, s.config, s.hooks, os.Executable, adjacentBootstrapEntries, readPublicBootstrap) != ""
}

func selectAdjacent(f *flow, c Config, h Hooks, executable func() (string, error), list func(string) ([]string, error), read func(string) ([]byte, error)) string {
	if f.page != pageInput || f.busy || f.attempted || len(f.bootstrap) != 0 {
		return ""
	}
	exe, err := executable()
	if err != nil || !filepath.IsAbs(exe) {
		return ""
	}
	dir := filepath.Dir(exe)
	names, err := list(dir)
	if err != nil || len(names) > maxAdjacentEntries {
		return ""
	}
	name, id := "", ""
	for _, candidate := range names {
		if candidateID := adjacentBootstrapID(candidate); candidateID != "" {
			if name != "" {
				return ""
			}
			name, id = candidate, candidateID
		}
	}
	if name == "" {
		return ""
	}
	data, err := read(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	preview, err := h.Preview(append([]byte(nil), data...))
	var bootstrap struct {
		InvitationID string `json:"invitationId"`
	}
	if err != nil || json.Unmarshal(data, &bootstrap) != nil || bootstrap.InvitationID != id || !previewAllowed(c, preview) || f.selectBootstrap(data, preview) != nil {
		return ""
	}
	return name
}

func (w *wizard) chooseBootstrap() {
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
}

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
			// Both file data and directory listing use bit 1. GENERIC_READ also
			// requires unrelated rights such as READ_CONTROL and FILE_READ_EA.
			access |= windows.SYNCHRONIZE
			if directory {
				access |= windows.FILE_LIST_DIRECTORY
			} else {
				access |= windows.FILE_READ_DATA
			}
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
