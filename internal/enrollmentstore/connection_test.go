package enrollmentstore

import (
	"path/filepath"
	"testing"

	"localrmm/internal/enrollmentcrypto"
)

func TestReplacementConnectionKeepsSQLitePolicy(t *testing.T) {
	for _, profile := range []string{
		enrollmentcrypto.CollectionProfile,
		enrollmentcrypto.CollectionProfileOperational,
		enrollmentcrypto.CollectionProfilePackages,
		enrollmentcrypto.CollectionProfileComplete,
	} {
		t.Run(profile, func(t *testing.T) {
			f := newFixture(t)
			f.config.Binding.CollectionProfile = profile
			f.challenge.CollectionProfile = profile
			if enrollmentcrypto.ManagedCollectionProfile(profile) {
				f.config.RecordLimit = 25
				f.config.InvitationLimit = 25
				f.config.PendingLimit = 25
			}
			s := f.open(t, filepath.Join(t.TempDir(), "private", "enrollment.sqlite"))
			ctx := t.Context()
			assertPolicy := func() {
				t.Helper()
				conn, err := s.db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				pragmas := map[string]int{
					"busy_timeout": 5000, "foreign_keys": 1, "trusted_schema": 0, "synchronous": 2,
				}
				if profile != enrollmentcrypto.CollectionProfileComplete {
					pragmas["max_page_count"] = 49152
				}
				for pragma, want := range pragmas {
					var got int
					if err := conn.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil || got != want {
						t.Errorf("%s = %d, want %d (err: %v)", pragma, got, want, err)
					}
				}
				var journalMode string
				if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || journalMode != "wal" {
					t.Errorf("journal_mode = %q, want wal (err: %v)", journalMode, err)
				}
			}
			assertPolicy()
			// Discard the original physical connection, without reopening the
			// store or changing any setting on a database connection.
			idleClosed := s.db.Stats().MaxIdleClosed
			s.db.SetMaxIdleConns(0)
			if stats := s.db.Stats(); stats.OpenConnections != 0 || stats.MaxIdleClosed <= idleClosed {
				t.Fatalf("initial connection was not discarded: %+v", stats)
			}
			assertPolicy()

			// Every call now obtains a fresh connection, including the public
			// readiness, enrollment write and enrollment read paths.
			if err := s.CheckReadable(ctx); err != nil {
				t.Fatal(err)
			}
			snapshot, err := s.CreateInvitation(ctx, f.createCommand())
			if err != nil {
				t.Fatal(err)
			}
			if got, err := s.Get(ctx, snapshot.InvitationID); err != nil || got != snapshot {
				t.Fatalf("invitation did not survive connection replacement: %v", err)
			}
		})
	}
}
