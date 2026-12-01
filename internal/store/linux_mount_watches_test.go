package store

import (
	"context"
	"errors"
	"localrmm/internal/linuxmountwatch"
	"strings"
	"testing"
	"time"
)

func mountFixture(t *testing.T) (*Store, string, linuxmountwatch.Input, linuxmountwatch.Command) {
	s, path := alarmStore(t)
	at := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	target := linuxmountwatch.Target{MountPoint: "/var", Filesystem: "ext4", FilesystemGroup: "fs_8_1"}
	in := linuxmountwatch.Input{DeviceID: "agent_" + strings.Repeat("a", 32), Identity: strings.Repeat("b", 64), SourceToken: "mountsource_" + strings.Repeat("c", 32), AuthorityUntil: at.Add(time.Hour), Available: true, Reason: "none", Generation: &linuxmountwatch.Generation{Sequence: 1, ID: "sample_" + strings.Repeat("d", 32), CapturedAt: at, ReceivedAt: at}, Sample: &linuxmountwatch.Sample{Target: target, MountID: "mount_3", UsedPercent: 95, TotalBytes: 1000, AvailableBytes: 50}}
	command := linuxmountwatch.Command{RequestID: "mountrequest_" + strings.Repeat("e", 32), SourceToken: in.SourceToken, Operation: "enable", Target: &target, Threshold: 90, Recovery: 80, RetentionAcknowledged: true}
	return s, path, in, command
}
func TestLinuxMountWatchStoreRestartAndDefaultOff(t *testing.T) {
	s, path, in, c := mountFixture(t)
	ctx := context.Background()
	now := in.Generation.CapturedAt
	clock := func() time.Time { return now }
	guard := func(time.Time) error { return nil }
	state, e := s.LinuxMountWatchState(ctx, in.DeviceID)
	if e != nil || state.Policy.Enabled {
		t.Fatal(e)
	}
	_, _, e = s.UpdateLinuxMountWatches(ctx, in, nil, true, clock, guard)
	if e != nil {
		t.Fatal(e)
	}
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM linux_mount_watches`).Scan(&n)
	if n != 0 {
		t.Fatal("default evaluation created policy")
	}
	state, _, e = s.UpdateLinuxMountWatches(ctx, in, &c, false, clock, guard)
	if e != nil || state.Revision != 1 {
		t.Fatal(e)
	}
	s.Close()
	s, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	state, e = s.LinuxMountWatchState(ctx, in.DeviceID)
	if e != nil || state.Revision != 1 || !state.Policy.Enabled {
		t.Fatal(e)
	}
	state, _, e = s.UpdateLinuxMountWatches(ctx, in, &c, false, clock, guard)
	if e != nil || state.Revision != 1 {
		t.Fatal("replay", e)
	}
}
func TestLinuxMountWatchStoreFinalLeaseAndMissingMarker(t *testing.T) {
	s, _, in, c := mountFixture(t)
	ctx := context.Background()
	now := in.Generation.CapturedAt
	n := 0
	_, _, e := s.UpdateLinuxMountWatches(ctx, in, &c, false, func() time.Time { return now }, func(time.Time) error {
		n++
		if n >= 3 {
			return errors.New("lease ended")
		}
		return nil
	})
	if e == nil {
		t.Fatal("expired final lease committed")
	}
	state, e := s.LinuxMountWatchState(ctx, in.DeviceID)
	if e != nil || state.Revision != 0 {
		t.Fatal("failed lease changed state")
	}
	_, _, e = s.UpdateLinuxMountWatches(ctx, in, &c, false, func() time.Time { return now }, func(time.Time) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.db.Exec(`DELETE FROM linux_mount_watch_markers`)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.LinuxMountWatchState(ctx, in.DeviceID); !errors.Is(e, ErrLinuxMountWatchUnavailable) {
		t.Fatal("missing marker recreated", e)
	}
}

func TestLinuxMountWatchStoreListValidatesCompleteSet(t *testing.T) {
	s, _, in, command := mountFixture(t)
	ctx := t.Context()
	if got, err := s.LinuxMountWatchStates(ctx); err != nil || len(got) != 0 {
		t.Fatalf("unused store should be empty; got %d states, err = %v", len(got), err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.LinuxMountWatchStates(canceled); !errors.Is(err, context.Canceled) || s.linuxMountWatchBlocked.Load() {
		t.Fatalf("canceled list should not latch storage; err = %v", err)
	}
	if _, _, err := s.UpdateLinuxMountWatches(ctx, in, &command, false, func() time.Time { return in.Generation.CapturedAt }, func(time.Time) error { return nil }); err != nil {
		t.Fatal(err)
	}
	states, err := s.LinuxMountWatchStates(ctx)
	if state := states[in.DeviceID]; err != nil || len(states) != 1 || state == nil || !state.Policy.Enabled || state.Revision != 1 {
		t.Fatalf("saved watch missing from list; got %d states, err = %v", len(states), err)
	}
	// Represent an incomplete store recovery: the saved-use marker remains but
	// no corresponding ledger was restored. It must not look like a fresh store.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM linux_mount_watches WHERE id=?`, in.DeviceID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LinuxMountWatchStates(ctx); !errors.Is(err, ErrLinuxMountWatchUnavailable) || got != nil {
		t.Fatalf("incomplete store must fail closed; got %d states, err = %v", len(got), err)
	}
	if !s.linuxMountWatchBlocked.Load() {
		t.Fatal("incomplete store did not latch")
	}
}

func TestLinuxMountWatchRestartAndFailedDowngradeResetConfidence(t *testing.T) {
	s, path, in, c := mountFixture(t)
	ctx := context.Background()
	now := in.Generation.CapturedAt
	clock := func() time.Time { return now }
	guard := func(time.Time) error { return nil }
	if _, _, e := s.UpdateLinuxMountWatches(ctx, in, &c, false, clock, guard); e != nil {
		t.Fatal(e)
	}
	now = now.Add(30 * time.Second)
	in.Generation = &linuxmountwatch.Generation{Sequence: 2, ID: "sample_" + strings.Repeat("2", 32), CapturedAt: now, ReceivedAt: now}
	state, _, e := s.UpdateLinuxMountWatches(ctx, in, nil, true, clock, guard)
	if e != nil || state.Check.Bad != 1 {
		t.Fatal("not pending", e)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if e = s.InterruptLinuxMountWatch(canceled, in.DeviceID); e == nil || !s.linuxMountWatchBlocked.Load() {
		t.Fatal("failed downgrade did not block")
	}
	s.Close()
	s, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now = now.Add(30 * time.Second)
	in.Generation = &linuxmountwatch.Generation{Sequence: 3, ID: "sample_" + strings.Repeat("3", 32), CapturedAt: now, ReceivedAt: now}
	state, _, e = s.UpdateLinuxMountWatches(ctx, in, nil, true, clock, guard)
	if e != nil || state.Check.Bad != 1 || len(state.Incidents) != 0 {
		t.Fatal("restart resumed unreset confidence", e)
	}
}
