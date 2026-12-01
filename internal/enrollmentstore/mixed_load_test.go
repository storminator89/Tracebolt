//go:build linux

package enrollmentstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"localrmm/internal/enrollmentstate"
	"localrmm/internal/lanstore"
	"localrmm/internal/operational"
)

// New observations and first-time revocations must not become replay or no-op
// benchmarks on iteration two. Only clone a closed, private, test-owned seed.
func mixedLoadSeed(b *testing.B, f operationalBudgetFixture) []byte {
	b.Helper()
	if err := f.store.Close(); err != nil {
		b.Fatal(err)
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(f.store.path + suffix); !errors.Is(err, os.ErrNotExist) {
			b.Fatalf("seed has unresolved %s sidecar: %v", suffix, err)
		}
	}
	data, err := os.ReadFile(f.store.path)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func mixedLoadRound(b *testing.B, dir string, seed []byte, f operationalBudgetFixture, raw []byte, at time.Time) (elapsed [3]time.Duration, accepted bool, poolWait time.Duration, poolCount int64) {
	b.Helper()
	work, err := os.MkdirTemp(dir, "round-")
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(work); err != nil {
			b.Error(err)
		}
	}()
	path := filepath.Join(work, "load.sqlite")
	if err := os.WriteFile(path, seed, 0600); err != nil {
		b.Fatal(err)
	}
	s, err := OpenExisting(path, f.fixture.config, f.fixture.issuerDER)
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	}()

	target, victim := f.identities[len(f.identities)-1], f.identities[0]
	revoke := control(victim, 99999)
	revoke.Now = at.Unix()
	same := target.InvitationID == victim.InvitationID
	ctx := context.Background()
	var read OperationalView
	var receipt lanstore.Receipt
	var terminal enrollmentstate.Snapshot
	var errs [3]error
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for i := range 3 {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-start
			began := time.Now()
			switch i {
			case 0:
				read, errs[i] = s.OperationalView(ctx, target.Approval.DeviceID, at)
			case 1:
				receipt, errs[i] = s.SaveObservation(ctx, target.InvitationID, target.Issuance.CertificateHash, raw, at)
			case 2:
				terminal, errs[i] = s.Terminate(ctx, enrollmentstate.TerminalCommand{Control: revoke, State: enrollmentstate.Revoked})
			}
			elapsed[i] = time.Since(began)
		})
	}
	ready.Wait()
	before := s.db.Stats()
	b.StartTimer()
	close(start)
	done.Wait()
	b.StopTimer()
	after := s.db.Stats()
	poolWait = after.WaitDuration - before.WaitDuration
	poolCount = after.WaitCount - before.WaitCount
	if errs[0] != nil || read.Sequence == nil || (*read.Sequence != 6 && *read.Sequence != 7) || (read.Status != "fresh" && !(same && read.Status == "revoked")) {
		b.Fatalf("unexpected read result (status=%s): %v", read.Status, errs[0])
	}
	if errs[2] != nil || terminal.State != enrollmentstate.Revoked {
		b.Fatalf("revocation not committed: %v", errs[2])
	}
	accepted = errs[1] == nil
	wantSeq := uint64(6)
	if accepted {
		wantSeq = 7
		if receipt.Duplicate || receipt.Sequence != 7 || !receipt.ReceivedAt.Equal(at) || !receipt.CollectedAt.Equal(at) {
			b.Fatal("ingest did not commit a new observation")
		}
	} else if !same || !errors.Is(errs[1], enrollmentstate.ErrState) {
		b.Fatalf("unexpected ingest error: %v", errs[1])
	}
	// Verify both operations from persisted state, not just return values.
	wantStatus := "fresh"
	if same {
		wantStatus = "revoked"
	}
	final, err := s.OperationalView(ctx, target.Approval.DeviceID, at)
	if err != nil || final.Status != wantStatus || final.Sequence == nil || *final.Sequence != wantSeq {
		b.Fatalf("unexpected target after batch: %s (%v)", final.Status, err)
	}
	if !same {
		final, err = s.OperationalView(ctx, victim.Approval.DeviceID, at)
		if err != nil || final.Status != "revoked" {
			b.Fatalf("target revocation lost: %v", err)
		}
	}
	return
}

// Nearest-rank empirical percentiles on sorted samples. Do not emit a tail with
// fewer than one observation per tail bucket.
func mixedLoadQuantile(sorted []time.Duration, p int) (time.Duration, bool) {
	n := len(sorted)
	if p < 1 || p > 100 || n < 1 || (p == 95 && n < 20) || (p == 99 && n < 100) {
		return 0, false
	}
	return sorted[(p*n+99)/100-1], true
}

func BenchmarkOperationalMixedLoad(b *testing.B) {
	for _, n := range []int{1, 10, 25} {
		b.Run(fmt.Sprintf("retained_%d", n), func(b *testing.B) {
			f := populatedOperationalBudgetAt(b, n)
			checkOperationalBudget(b, f)
			at := f.samples[5].CollectedAt.Add(time.Second)
			raw := budgetOperationalFrame(b, 7, budgetDeviceSample(budgetSoftwareSnapshot(b, at, operational.MaxSnapshotBytes-1), n, 7))
			seed := mixedLoadSeed(b, f)
			dir := b.TempDir()
			var samples [4][]time.Duration // read, accepted ingest, revoked ingest, revoke
			var poolWait time.Duration
			var poolCount int64
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				d, accepted, wait, count := mixedLoadRound(b, dir, seed, f, raw, at)
				samples[0] = append(samples[0], d[0])
				ingest := 1
				if !accepted {
					ingest = 2
				}
				samples[ingest] = append(samples[ingest], d[1])
				samples[3] = append(samples[3], d[2])
				poolWait += wait
				poolCount += count
				b.StartTimer()
			}
			b.ReportMetric(float64(poolCount)/float64(b.N), "pool-waits/batch")
			b.ReportMetric(float64(poolWait.Nanoseconds())/1e6/float64(b.N), "pool-wait-ms/batch")
			for i, name := range []string{"read", "ingest-accepted", "ingest-revoked", "revoke"} {
				s := samples[i]
				slices.Sort(s)
				b.ReportMetric(float64(len(s)), name+"-samples")
				for _, p := range []int{50, 95, 99} {
					if v, ok := mixedLoadQuantile(s, p); ok {
						b.ReportMetric(float64(v.Nanoseconds())/1e6, fmt.Sprintf("%s-p%d-ms", name, p))
					}
				}
			}
		})
	}
}

func TestMixedLoadQuantile(t *testing.T) {
	s := make([]time.Duration, 100)
	for i := range s {
		s[i] = time.Duration(i + 1)
	}
	for _, tc := range []struct {
		n, p, intValue int
		ok             bool
	}{
		{1, 0, 0, false}, {1, 101, 0, false}, {0, 50, 0, false}, {1, 50, 1, true}, {19, 95, 0, false}, {20, 95, 19, true}, {99, 99, 0, false}, {100, 99, 99, true}, {7, 50, 4, true},
	} {
		v, ok := mixedLoadQuantile(s[:tc.n], tc.p)
		if ok != tc.ok || v != time.Duration(tc.intValue) {
			t.Errorf("n=%d p=%d: %v, %v", tc.n, tc.p, v, ok)
		}
	}
}
