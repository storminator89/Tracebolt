package enrollmentstore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMacOSStoreOpenPoliciesNeverAdoptOrRecreate(t *testing.T) {
	f := newFixture(t)
	f.config.Platform = "darwin"
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "macos.db")
	if s, err := OpenExisting(path, f.config, f.issuerDER); err == nil {
		s.Close()
		t.Fatal("missing ledger created")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("existing-only created parent")
	}
	s, err := Create(path, f.config, f.issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if adopted, err := Create(path, f.config, f.issuerDER); err == nil {
		adopted.Close()
		t.Fatal("create-only adopted existing ledger")
	}
	s, err = OpenExisting(path, f.config, f.issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if recreated, err := OpenExisting(path, f.config, f.issuerDER); err == nil {
		recreated.Close()
		t.Fatal("missing used ledger recreated")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		fragment := path + suffix
		if err = os.WriteFile(fragment, []byte("orphan"), 0600); err != nil {
			t.Fatal(err)
		}
		if s, err = Create(path, f.config, f.issuerDER); err == nil {
			s.Close()
			t.Fatal("orphan sidecar adopted")
		}
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("failed create left ledger")
		}
		if err = os.Remove(fragment); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenRejectsOrphanedSQLiteState(t *testing.T) {
	f := newFixture(t)
	for _, suffix := range []string{"-journal", "-shm", "-wal"} {
		t.Run(suffix, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "enrollment.db")
			const retained = "partial restore fixture"
			if err := os.WriteFile(path+suffix, []byte(retained), 0600); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(path, f.config, f.issuerDER); err == nil {
				s.Close()
				t.Fatal("treated partial restore as a fresh ledger")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("created a main database")
			}
			if b, err := os.ReadFile(path + suffix); err != nil || string(b) != retained {
				t.Fatal("changed retained state")
			}
		})
	}
}
