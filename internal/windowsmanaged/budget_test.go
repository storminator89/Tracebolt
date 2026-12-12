package windowsmanaged

import (
	"encoding/json"
	"reflect"
	"testing"
)

func BenchmarkInventoryPreview(b *testing.B) {
	r := largeReport()
	b.ReportAllocs()
	for b.Loop() {
		s, _, err := FromReportForProcessMetrics(r, fixtureGeneration, 127)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := FitPreviewBudgetWithSelfPID(s, 26<<10, 127); err != nil {
			b.Fatal(err)
		}
	}
}

// Compare every byte boundary with a direct re-encoding of a small preview.
// Includes a protected non-tail PID, an already partial source and escaped text.
func TestPreviewBudgetExactBoundaries(t *testing.T) {
	r := fixtureReport()
	r.Processes.Rows = append(r.Processes.Rows, Process{PID: 25, Name: "<app&>.exe"})
	r.Services.Complete, r.Services.Quality = false, "limited"
	original, _, err := FromReport(r, fixtureGeneration)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(original)
	want, err := Decode(before)
	if err != nil {
		t.Fatal(err)
	}
	for {
		raw, _ := json.Marshal(want)
		got, err := FitPreviewBudgetWithSelfPID(original, len(raw), 23)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("incorrect exact fit", len(raw), err)
		}
		largest, size := -1, 2
		for i, rows := range []any{want.Processes.Rows, want.Services.Rows, want.Software.Rows, want.Network.Rows} {
			if i == 0 && processDropIndex(want.Processes.Rows, 23) < 0 {
				continue
			}
			encoded, _ := json.Marshal(rows)
			if len(encoded) > size {
				largest, size = i, len(encoded)
			}
		}
		got, err = FitPreviewBudgetWithSelfPID(original, len(raw)-1, 23)
		if largest < 0 {
			if err != ErrSnapshotLimit {
				t.Fatal("dropped required fields", err)
			}
			break
		}
		switch largest {
		case 0:
			if e := trimProcesses(&want.Processes, len(want.Processes.Rows)-1, 23); e != nil {
				t.Fatal(e)
			}
		case 1:
			trimRows(&want.Services, len(want.Services.Rows)-1)
		case 2:
			trimRows(&want.Software, len(want.Software.Rows)-1)
		case 3:
			trimRows(&want.Network, len(want.Network.Rows)-1)
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("incorrect trim", len(raw), err)
		}
	}
	after, _ := json.Marshal(original)
	if string(before) != string(after) {
		t.Fatal("caller snapshot changed")
	}
}
