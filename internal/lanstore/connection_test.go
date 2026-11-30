package lanstore

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestReplacementConnectionKeepsSQLitePolicy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only LAN store")
	}
	s, err := Open(filepath.Join(t.TempDir(), "private", "lan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Drop the idle connection created during Open, forcing the next query
	// through the driver's fresh-connection path rather than a store reopen.
	s.db.SetMaxIdleConns(0)
	conn, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for pragma, want := range map[string]int{"foreign_keys": 1, "busy_timeout": 5000, "synchronous": 2} {
		var got int
		if err := conn.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s on replacement connection = %d; want %d", pragma, got, want)
		}
	}
}
