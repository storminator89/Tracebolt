package linuxcve

import (
	"context"
	"errors"
	"localrmm/internal/debianversion"
	"localrmm/internal/linuxpackages"
	"testing"
)

func TestUbuntuNoPartialFixFromConflictingRanges(t *testing.T) {
	// All examples start with a match for the installed source version.
	// The whole record, not its first range, must justify the displayed fix.
	for _, tc := range []struct {
		name, events string
	}{
		{"inverted", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"5.0-1"},{"fixed":"4.0-1"}]`},
		{"empty", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"4.0-1"},{"fixed":"4.0-01"}]`},
		{"overlap", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"1.0-1"},{"fixed":"4.0-1"}]`},
		{"reverse overlap", `[{"introduced":"1.0-1"},{"fixed":"4.0-1"},{"introduced":"0"},{"fixed":"3.0-1"}]`},
		{"fix still affected", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"2.5-1"},{"fixed":"4.0-1"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := parse(t, UbuntuProvider, osvPayload("Ubuntu:24.04:LTS", tc.events))
			m, rows := inventory(t, linuxpackages.Ubuntu2404, []linuxpackages.PackageRow{row("openssl", "openssl", "2.0-1")}, testNow)
			r, raw := completedDetails(t, s, m, rows)
			if !r.Coverage.EvaluationComplete || r.UnassessedRecordCount != 1 || !hasReason(r, "vendor_range_unsupported") || r.Coverage.MatchedFindingCount != 0 || r.Coverage.MatchedWarningCount != 0 || len(r.Findings) != 0 {
				t.Fatal("ambiguous record produced an assessment", r.Coverage)
			}
			p, e := QueryFindings(context.Background(), s, m, rows, debianversion.Comparator{}, testNow, AssessmentIdentity{}, raw, findingQuery(r, 0, 100))
			if e != nil || !p.Exhausted || p.ScannedCheckCount != 1 || len(p.Items) != 0 {
				t.Fatal("detail replay disagreed with the summary", e, p)
			}
			if _, e = QueryBinaries(context.Background(), s, m, rows, debianversion.Comparator{}, testNow, AssessmentIdentity{}, raw, binaryQuery(r, 0, 0)); !errors.Is(e, ErrDetailQuery) {
				t.Fatal("unassessed record exposed binaries", e)
			}
		})
	}
}

func TestUbuntuDisjointRangesAndInterruptedMatch(t *testing.T) {
	s := parse(t, UbuntuProvider, osvPayload("Ubuntu:24.04:LTS", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"4.0-1"},{"fixed":"5.0-1"}]`))
	m, rows := inventory(t, linuxpackages.Ubuntu2404, []linuxpackages.PackageRow{
		row("aa", "openssl", "2.0-1"), row("bb", "openssl", "3.0-1"), row("cc", "openssl", "4.0-1"), row("dd", "openssl", "5.0-1"),
	}, testNow)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, raw, e := EvaluateStep(ctx, s, m, rows, &cancelOnCall{target: 2, cancel: cancel}, testNow, AssessmentIdentity{}, nil)
	if e != nil || len(raw) != 0 || r.Continuation.State != "blocked" || r.Coverage.CompletedCheckCount != 0 || r.Coverage.MatchedFindingCount != 0 {
		t.Fatal("partial match committed before checking the next range", e, r.Coverage)
	}
	r, raw = completedDetails(t, s, m, rows)
	if r.UnassessedRecordCount != 0 || r.Coverage.MatchedWarningCount != 1 || r.Coverage.MatchedFindingCount != 2 || len(r.Findings) != 2 || r.Findings[0].PublishedFixedVersion != "3.0-1" || r.Findings[1].PublishedFixedVersion != "5.0-1" {
		t.Fatal("lost disjoint intervals", r.Coverage, r.Findings)
	}
	p, e := QueryFindings(context.Background(), s, m, rows, debianversion.Comparator{}, testNow, AssessmentIdentity{}, raw, findingQuery(r, 0, 100))
	if e != nil || !p.Exhausted || len(p.Items) != 2 || p.Items[0].CheckIndex != 0 || p.Items[1].CheckIndex != 2 {
		t.Fatal("unexpected disjoint replay", e, p)
	}
}

func TestUbuntuFirstMatchCheckpointNotReused(t *testing.T) {
	// Binding produced by the pre-change evaluator for this synthetic input.
	const legacyID = "9b5e1c85d9ee26c14ef33fed7e2cf028f48af4117d559076f28f0d030b9958bc"
	s := parse(t, UbuntuProvider, osvPayload("Ubuntu:24.04:LTS", `[{"introduced":"0"},{"fixed":"3.0-1"},{"introduced":"5.0-1"},{"fixed":"4.0-1"}]`))
	m, rows := inventory(t, linuxpackages.Ubuntu2404, []linuxpackages.PackageRow{row("openssl", "openssl", "2.0-1")}, testNow)
	r, raw := completedDetails(t, s, m, rows)
	if r.Continuation.AssessmentID == legacyID {
		t.Fatal("first-match checkpoint would bypass range validation")
	}
	q := findingQuery(r, 0, 100)
	q.AssessmentID = legacyID
	if _, err := QueryFindings(context.Background(), s, m, rows, debianversion.Comparator{}, testNow, AssessmentIdentity{}, raw, q); !errors.Is(err, ErrDetailBinding) {
		t.Fatal("old detail cursor accepted", err)
	}
}
