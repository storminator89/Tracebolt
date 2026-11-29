package enrollmentclient

import (
	"errors"
	"os"
	"slices"
	"testing"

	"localrmm/internal/renewalidentity"
	"localrmm/internal/windowsagentconfig"
)

type artifactProfileStore struct {
	enrollmentStorage
	t       *testing.T
	allowed []string
	read    []string
	present string
}

func (s *artifactProfileStore) Read(name string) ([]byte, error) {
	s.read = append(s.read, name)
	if s.allowed != nil && !slices.Contains(s.allowed, name) {
		s.t.Errorf("read outside protected store schema: %s", name)
		return nil, ErrState
	}
	if name == s.present {
		return []byte("fixture"), nil
	}
	return nil, os.ErrNotExist
}

func (s *artifactProfileStore) TelemetryExists() (bool, error) { return false, nil }

func TestNonrenewableWindowsArtifactValidationUsesProtectedSchema(t *testing.T) {
	store := &artifactProfileStore{t: t, allowed: windowsagentconfig.Enrollment("", false).Names}
	s := &session{&sessionData{store: store, l: ledger{&ledgerData{}}}}
	if err := s.validateArtifactsForPlatform("windows"); err != nil {
		t.Fatalf("fresh nonrenewable Windows enrollment rejected: %v", err)
	}
	want := []string{"agent-key.pem", "agent-cert.pem", "agent.json", "server-ca.pem", "ready.json"}
	if !slices.Equal(store.read, want) {
		t.Fatalf("read %v, want %v", store.read, want)
	}
	store.present = "ready.json"
	if err := s.validateArtifactsForPlatform("windows"); !errors.Is(err, ErrState) {
		t.Fatalf("unexpected ready file must still fail closed, got %v", err)
	}
}

func TestNonrenewablePortableArtifactValidationRejectsRenewalFiles(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		for _, name := range []string{renewalidentity.ManifestName, renewalidentity.LedgerName} {
			t.Run(goos+"/"+name, func(t *testing.T) {
				store := &artifactProfileStore{t: t, present: name}
				s := &session{&sessionData{store: store, l: ledger{&ledgerData{}}}}
				if err := s.validateArtifactsForPlatform(goos); !errors.Is(err, ErrState) {
					t.Fatalf("unexpected renewal file must still fail closed, got %v", err)
				}
			})
		}
	}
}
