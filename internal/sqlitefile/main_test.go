package sqlitefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmptyMainPreservesSidecars(t *testing.T) {
	for _, suffix := range []string{"-journal", "-shm", "-wal"} {
		t.Run(suffix, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "main.db")
			// Even empty files can be left by an interrupted copy.
			for _, name := range []string{path, path + suffix} {
				if err := os.WriteFile(name, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if created, err := PrepareMain(path); err == nil || created {
				t.Fatal("accepted incomplete file set")
			}
			for _, name := range []string{path, path + suffix} {
				if info, err := os.Lstat(name); err != nil || info.Size() != 0 {
					t.Fatal("changed an existing file")
				}
			}
		})
	}
}

func TestFreshAndExistingMain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.db")
	if created, err := PrepareMain(path); err != nil || !created {
		t.Fatalf("fresh database: created %t, err %v", created, err)
	}
	if created, err := PrepareMain(path); err != nil || created {
		t.Fatalf("existing empty file without sidecars: created %t, err %v", created, err)
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.WriteFile(name, []byte("retained"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if created, err := PrepareMain(path); err != nil || created {
		t.Fatalf("existing nonempty database: created %t, err %v", created, err)
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if b, err := os.ReadFile(name); err != nil || string(b) != "retained" {
			t.Fatal("changed an existing file")
		}
	}
}
