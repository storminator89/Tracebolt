//go:build windows

package enrollmentclient

import (
	"os"
	"slices"
	"testing"

	"localrmm/internal/windowsagentconfig"
)

type nonRenewableWindowsStore struct{ recoveryWriteFixture }

func (*nonRenewableWindowsStore) Read(name string) ([]byte, error) {
	if !slices.Contains(windowsagentconfig.Enrollment("", false).Names, name) {
		return nil, ErrState
	}
	return nil, os.ErrNotExist
}

func TestNonRenewableWindowsEnrollmentValidatesFixedStore(t *testing.T) {
	store := &nonRenewableWindowsStore{}
	s := &session{&sessionData{store: store, l: ledger{&ledgerData{Bootstrap: Bootstrap{Profile: "tls"}}}}}
	if err := s.validateArtifacts(); err != nil {
		t.Fatalf("an empty non-renewable Windows store must pass artifact validation: %v", err)
	}
	if store.writes != 0 || store.telemetry != 0 {
		t.Fatal("artifact validation modified the store")
	}
}
