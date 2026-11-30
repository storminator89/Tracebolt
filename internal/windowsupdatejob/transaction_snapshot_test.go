package windowsupdatejob

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstate"
)

// The two values crossing the store interface can differ: the second is only
// returned after the store's final check and commit. Exercise each boundary
// independently without relying on SQLite to reject the fixture first.
type snapshotBoundaryStore struct {
	raw               []byte
	current           Current
	onEntry, onReturn func(*Record)
	beforeFinal       func()
}

func (s *snapshotBoundaryStore) WindowsUpdateEnrollmentBinding() enrollmentstate.Binding {
	return enrollmentstate.Binding{InstanceID: s.current.Binding.ManagerID, Profile: "tls", CollectionProfile: enrollmentcrypto.CollectionProfileWindowsInventory}
}

func (s *snapshotBoundaryStore) WindowsUpdateJobTransaction(ctx context.Context, _ Binding, _ ed25519.PublicKey, now time.Time, fn func(*Record, Current, time.Time) error) (Record, time.Time, error) {
	r, err := DecodeRecord(s.raw)
	if err != nil {
		return Record{}, now, err
	}
	if s.onEntry != nil {
		s.onEntry(&r)
	}
	if err := fn(&r, s.current, now); err != nil {
		return Record{}, now, err
	}
	if s.beforeFinal != nil {
		s.beforeFinal()
	}
	if err := CheckFinal(ctx); err != nil {
		return Record{}, now, err
	}
	raw, err := EncodeRecord(r)
	if err != nil {
		return Record{}, now, err
	}
	s.raw = raw
	if s.onReturn != nil {
		s.onReturn(&r)
	}
	return r, now, nil
}

func snapshotManager(t *testing.T) (*workflowFixture, *Manager, *snapshotBoundaryStore) {
	t.Helper()
	f := fixture(t)
	f.approve(t)
	s := &snapshotBoundaryStore{raw: bytes.Clone(f.m.raw), current: f.guard.current}
	m, err := OpenTransactional(context.Background(), s, f.consent.Binding, f.key, func() time.Time { return f.at })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return f, m, s
}

func TestStatusSnapshotIndependentlyChecksEntryAndReturn(t *testing.T) {
	for _, boundary := range []string{"entry", "return"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, s := snapshotManager(t)
			ctx, device := context.Background(), f.consent.Binding.DeviceID
			if v, err := m.View(ctx, device, f.actor, f.id); err != nil || v.Job == nil || v.Job.State != "approved" {
				t.Fatalf("first valid snapshot: %v", err)
			}
			// Leave job identity and binding unchanged, but make the stored
			// selection disagree with the signed challenge.
			change := func(r *Record) { r.Jobs[0].Selection.Revision++ }
			if boundary == "entry" {
				s.onEntry = change
			} else {
				s.onReturn = change
			}
			h, err := m.History(ctx, device)
			if !errors.Is(err, ErrIntegrity) || len(h.Jobs) != 0 || m.PublicKey() != nil {
				t.Fatalf("changed %s snapshot was not rejected fail-closed: %v", boundary, err)
			}
		})
	}
}

func TestFinalClaimFenceUsesIndependentBeforeImage(t *testing.T) {
	f, m, s := snapshotManager(t)
	allowed := true
	if err := m.ConfigureOperatorPolicy(func(actor string) bool { return allowed && actor == f.actor }); err != nil {
		t.Fatal(err)
	}
	// The initial check admits the claim, then the operator loses permission
	// at the commit fence. A shared Jobs slice would hide the new ClaimedAt.
	s.beforeFinal = func() { allowed = false }
	ctx := context.Background()
	if envelope, err := m.Claim(ctx, f.id); !errors.Is(err, ErrAuthority) || len(envelope) != 0 {
		t.Fatalf("claim delivered after policy changed: %v", err)
	}
	s.beforeFinal = nil
	v, err := m.View(ctx, f.consent.Binding.DeviceID, f.actor, f.id)
	if err != nil || v.Job == nil || v.Job.State != "approved" {
		t.Fatalf("rejected claim changed durable state: %v", err)
	}
}
