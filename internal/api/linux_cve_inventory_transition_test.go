package api

import (
	"context"
	"fmt"
	"localrmm/internal/fullinventory"
	"localrmm/internal/inventoryledger"
	"localrmm/internal/linuxcve"
	"localrmm/internal/linuxpackages"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestLinuxCVETracksNewInventoryWithoutReusingOldEvidence(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	const fixed = "2:1.0-2"
	amd := fixtureCVEPackages()[0]
	arm := amd
	arm.Architecture = "arm64"
	f := cveFixture(t, now, []linuxpackages.PackageRow{amd, arm})
	state := newTestLinuxCVEState(t, f, func() time.Time { return now })
	// Exercise the official Debian parser on synthetic data without contacting the feed.
	snapshot, err := linuxcve.ParseOfficialDebianBytes(context.Background(),
		[]byte(`{"fixture":{"CVE-2026-999999":{"releases":{"trixie":{"status":"resolved","fixed_version":"2:1.0-2"}}}}}`),
		now.Add(-time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.feeds.Replace(snapshot, now); err != nil {
		t.Fatal(err)
	}
	first := completeCVEFixture(t, f, state)
	if first.Report == nil || len(first.Report.Findings) != 1 || len(first.Report.Findings[0].Binaries) != 2 {
		t.Fatalf("expected one affected source version spanning both architectures: %+v", first.Report)
	}
	assertOldDetailRejected := func(old linuxCVEView) {
		t.Helper()
		w := readCVEDetailFixture(t, f, state, "findings", cveFindingsInput(old, 0, 10), nil)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cve_assessment_changed") {
			t.Fatalf("old detail query: HTTP %d: %s", w.Code, w.Body.String())
		}
	}
	replace := func(rows []linuxpackages.PackageRow) {
		t.Helper()
		now = now.Add(time.Hour)
		sequence := f.view.CompleteBinding.Sequence + 1
		m, _, err := fullinventory.Build(context.Background(), fullinventory.SourceInventory{
			GenerationID: fmt.Sprintf("sample_%032x", sequence),
			CollectedAt:  now.Add(-time.Minute),
			Release:      f.view.Complete.Manifest.Release,
			Rows:         rows,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := fullinventory.ManifestDigest(m)
		if err != nil {
			t.Fatal(err)
		}
		f.view.CompleteBinding.Sequence = sequence
		f.view.CompleteBinding.GenerationID = m.GenerationID
		f.view.CompleteBinding.ManifestHash = hash
		f.view.Complete = &inventoryledger.GenerationStatus{
			Manifest: m, State: "complete", CompletedAt: now.Add(-30 * time.Second),
			ExpiresAt: m.CollectedAt.Add(inventoryledger.ObservationTTL),
		}
		f.rows = rows
	}
	checkEvidence := func(previous, current linuxCVEView) {
		t.Helper()
		if current.Report == nil || current.Inventory == nil || current.Report.Feed == nil ||
			current.Inventory.GenerationID != f.view.CompleteBinding.GenerationID ||
			!current.Inventory.CollectedAt.Equal(f.view.Complete.Manifest.CollectedAt) ||
			current.Report.Continuation.AssessmentID == previous.Report.Continuation.AssessmentID ||
			*current.Report.Feed != *previous.Report.Feed ||
			current.Report.Status != "partial" || !current.Report.Coverage.EvaluationComplete {
			t.Fatalf("expected a fresh complete comparison with limited coverage and unchanged advisory: %+v", current)
		}
	}
	amd.SourceVersion, amd.Version = fixed, fixed+"+b2"
	// A binary can compare equal to the fixed version but still be mapped to an older source.
	arm.Version = fixed
	replace([]linuxpackages.PackageRow{amd, arm})
	assertOldDetailRejected(first)
	second := completeCVEFixture(t, f, state)
	checkEvidence(first, second)
	if findings := second.Report.Findings; second.Report.Coverage.MatchedWarningCount != 1 ||
		len(findings) != 1 || len(findings[0].Binaries) != 1 ||
		findings[0].Binaries[0].Architecture != "arm64" ||
		findings[0].InstalledSourceVersion != arm.SourceVersion ||
		findings[0].PublishedFixedVersion != fixed {
		t.Fatalf("the older arm64 source version must remain matched: %+v", findings)
	}

	arm.SourceVersion = fixed
	replace([]linuxpackages.PackageRow{amd, arm})
	assertOldDetailRejected(second)
	third := completeCVEFixture(t, f, state)
	checkEvidence(second, third)
	if c := third.Report.Coverage; c.TotalCheckCount != 1 || c.MatchedWarningCount != 0 ||
		c.MatchedFindingCount != 0 || len(third.Report.Findings) != 0 {
		t.Fatalf("expected one re-evaluated comparison without matches, not a remediation verdict: %+v", third.Report)
	}

	now = now.Add(inventoryledger.ObservationTTL)
	w, expired := readCVEFixture(t, f, state, nil)
	if w.Code != http.StatusOK || expired.Status != "inventory_unavailable" || expired.Report != nil {
		t.Fatalf("expired inventory must not serve the cached zero-match assessment: HTTP %d: %s", w.Code, w.Body.String())
	}
}
