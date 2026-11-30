package windowsservice

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestSetupInspectionDoesNotReportUnconfirmedState(t *testing.T) {
	for _, owned := range []bool{false, true} {
		for _, interrupted := range []bool{false, true} {
			b, r := activeRemovalFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			want := errors.New("handle close failed")
			if interrupted {
				b.service.closeHook = cancel
				want = context.Canceled
			} else {
				b.service.closeErr = want
			}
			var snap Snapshot
			var err error
			if owned {
				snap, err = inspectOwned(ctx, b, r)
			} else {
				snap, err = inspect(ctx, b)
			}
			cancel()
			if !errors.Is(err, want) || !reflect.DeepEqual(snap, Snapshot{}) || b.service.handles != 0 || b.s.closes != 1 {
				t.Errorf("owned=%t interrupted=%t evidence=%t err=%v handles=%d closes=%d", owned, interrupted, snap.Exists, err, b.service.handles, b.s.closes)
			}
		}
	}
}

func TestSetupDoesNotCreateServiceOnAmbiguousAbsence(t *testing.T) {
	b := fixtureBackend(t)
	p, err := plan(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("SCM cleanup failed")
	b.errorOpen = errors.Join(ErrNotInstalled, fault)
	if _, err := install(context.Background(), b, p); !errors.Is(err, fault) || b.created != 0 {
		t.Fatalf("ambiguous observation reached Create: count=%d, err=%v", b.created, err)
	}
}

func TestSetupInspectionKeepsQueryAndCleanupCausesButNotPartialSnapshot(t *testing.T) {
	b, _ := activeRemovalFixture(t)
	query, closeErr := errors.New("SCM query failed"), errors.New("handle close failed")
	b.s.inspectError, b.service.closeErr = query, closeErr
	snap, err := inspect(context.Background(), b)
	if !errors.Is(err, query) || !errors.Is(err, closeErr) || !reflect.DeepEqual(snap, Snapshot{}) || b.s.closes != 1 {
		t.Fatal("partial snapshot escaped or primary/cleanup failure lost")
	}
}

func TestSetupInspectionRequiresUninterruptedAbsence(t *testing.T) {
	b, _ := activeRemovalFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.absent, b.openHook = true, cancel
	snap, err := inspect(ctx, b)
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(snap, Snapshot{}) {
		t.Fatal("cancelled open was interpreted as successful service absence")
	}
}
