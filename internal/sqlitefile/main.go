// Package sqlitefile distinguishes a new database from a partial set of SQLite files.
package sqlitefile

import (
	"errors"
	"os"
)

var errIncomplete = errors.New("incomplete SQLite file set; keep all files and inspect offline")

// PrepareMain reuses a regular main file or exclusively creates one with mode
// 0600. Sidecars without a nonempty main are retained, never handed to SQLite
// as a new database. A close failure is uncertain; do not remove the file.
// Callers still enforce their own path protections, schema and open policy.
// This does not lock out an external restore or prove a complete, fresh backup.
func PrepareMain(path string) (created bool, err error) {
	info, err := os.Lstat(path)
	exists := err == nil
	if exists {
		if !info.Mode().IsRegular() {
			return false, errors.New("SQLite main file is not a regular file")
		}
		if info.Size() > 0 {
			return false, nil
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			return false, errIncomplete
		}
	}
	if exists {
		return false, nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return false, err
	}
	if err := file.Close(); err != nil {
		return false, err
	}
	return true, nil
}
