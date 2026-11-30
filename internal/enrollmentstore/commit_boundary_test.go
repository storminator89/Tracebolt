package enrollmentstore

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"localrmm/internal/enrollmentstate"
)

func TestCommitBoundaryAfterDeferredChecks(t *testing.T) {
	tests := []struct {
		name string
		want error
	}{
		{name: "unchanged"},
		{name: "storage_policy_changed", want: ErrStorage},
		{name: "canceled", want: context.Canceled},
		{name: "authority_denied", want: enrollmentstate.ErrProof},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, store, _, active, _ := completeFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ran := false
			err := store.transact(ctx, func(tx *transaction) error {
				command := enrollmentstate.TerminalCommand{Control: control(active, 7), State: enrollmentstate.Revoked}
				if _, err := tx.engine.Terminate(ctx, command); err != nil {
					return err
				}
				tx.beforeCommit = append(tx.beforeCommit, func() error {
					ran = true
					expected, err := tx.engine.EncodeTrustedLedger()
					if err != nil {
						return err
					}
					var ledger []byte
					if err := tx.conn.QueryRowContext(ctx, `SELECT ledger FROM enrollment_state WHERE id=1`).Scan(&ledger); err != nil {
						return err
					}
					if !bytes.Equal(ledger, expected) {
						t.Error("deferred check ran before staged writes")
					}
					switch tt.name {
					case "storage_policy_changed":
						// Simulate capacity-policy drift on this disposable connection.
						// Lower its limit; do not write files or create a large WAL.
						var pages int
						if err := tx.conn.QueryRowContext(ctx, `PRAGMA max_page_count=1024`).Scan(&pages); err != nil {
							return err
						}
						if pages != 1024 {
							t.Error("fixture did not lower the connection limit")
						}
					case "canceled":
						cancel()
					case "authority_denied":
						return enrollmentstate.ErrProof
					}
					return nil
				})
				return nil
			})
			if !ran || !errors.Is(err, tt.want) {
				t.Fatalf("deferred check ran=%t; result=%v, want %v", ran, err, tt.want)
			}
			got, err := store.Get(context.Background(), active.InvitationID)
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == nil {
				if got.State != enrollmentstate.Revoked || got.Revision != active.Revision+1 {
					t.Fatal("authorized transition was not committed")
				}
			} else if got.State != active.State || got.Revision != active.Revision {
				t.Fatal("rejected transaction persisted a provisional transition")
			}
		})
	}
}
