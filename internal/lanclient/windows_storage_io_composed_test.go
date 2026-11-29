//go:build linux

package lanclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"localrmm/internal/lanstore"
	"localrmm/internal/model"
	"localrmm/internal/windowsadapters"
	"localrmm/internal/windowshardware"
	"localrmm/internal/windowsinventory"
	"localrmm/internal/windowsmanaged"
	"localrmm/internal/windowsnetwork"
	"localrmm/internal/windowssessions"
	"localrmm/internal/windowsstorage"
	"localrmm/internal/windowsstorageio"
	"localrmm/internal/windowsvolumes"
	"strings"
	"testing"
	"time"
)

func TestWindowsStorageIOComposedMaximumFitsBeforeBindings(t *testing.T) {
	t.Run("existing fitting", func(t *testing.T) { testWindowsStorageIOComposedMaximum(t, false) })
	t.Run("preserve populated groups", func(t *testing.T) { testWindowsStorageIOComposedMaximum(t, true) })
}

func testWindowsStorageIOComposedMaximum(t *testing.T, balance bool) {
	m := windowsMaterialFixture(t, "http-test")
	ctx := withProcessMetricSelfPID(context.Background(), 7)
	if balance {
		ctx = context.WithValue(ctx, windowsComposedFrameBudgetKey{}, true)
	}
	f, _, err := collectWindowsFrame(context.Background(), m.config, 1, func(_ context.Context, g string) (windowsmanaged.Snapshot, model.Device, error) {
		r := syntheticWindowsReport(time.Now().UTC().Add(-2 * time.Second))
		r.Processes.Rows = []windowsinventory.Process{}
		for i := 1; i <= 128; i++ {
			r.Processes.Rows = append(r.Processes.Rows, windowsinventory.Process{PID: uint32(i), Name: strings.Repeat("p", 250), Threads: 1})
		}
		r.Services.Quality, r.Services.Complete = "healthy", true
		for i := 1; i <= 128; i++ {
			r.Services.Rows = append(r.Services.Rows, windowsinventory.Service{Name: fmt.Sprintf("Service%03d", i) + strings.Repeat("x", 60), DisplayName: "Fixture", State: "running", PID: 7})
		}
		r.Software.Quality, r.Software.Complete = "healthy", true
		for i := 1; i <= 128; i++ {
			r.Software.Rows = append(r.Software.Rows, windowsinventory.Software{Name: fmt.Sprintf("%03d", i) + strings.Repeat("s", 240), Version: "1", Publisher: "Fixture", RegistryView: "64"})
		}
		return windowsmanaged.FromReport(r, g)
	})
	if err != nil {
		t.Fatal(err)
	}
	original := *f.WindowsInventory
	reserved, e := windowsmanaged.FitPreviewBudgetWithSelfPID(original, windowsStorageIOBaseBytes, 7)
	if e != nil {
		t.Fatal(e)
	}
	f.WindowsInventory = &reserved
	reservedRaw, _ := json.Marshal(reserved)
	if len(reservedRaw) > windowsStorageIOBaseBytes || reserved.Processes.ObservedCount != original.Processes.ObservedCount || reserved.Services.ObservedCount != original.Services.ObservedCount || reserved.Software.ObservedCount != original.Software.ObservedCount || reserved.CollectedAt != original.CollectedAt || reserved.GenerationID != original.GenerationID {
		t.Fatal("reservation changed identity/counts")
	}
	padding := 2100
	if balance {
		padding = 400
	}
	f.Observation.Privacy = []string{strings.Repeat("a", padding), strings.Repeat("b", padding), strings.Repeat("c", padding), "HTTP-test plaintext."}
	f, _, err = appendWindowsEvents(ctx, m, f, eventConsentFixture(m), eventSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsVolumes(ctx, m, f, volumeConsentFixture(m), func(ctx context.Context, generation string, c windowsvolumes.Consent, sender string) (windowsvolumes.Snapshot, error) {
		s, err := volumeSourceFixture(ctx, generation, c, sender)
		if balance {
			row := s.Rows[0]
			for i := 0; i < 4; i++ {
				row.VolumeID = fmt.Sprintf(`\\?\Volume{21111111-2222-3333-4444-%012x}\`, i)
				s.Rows = append(s.Rows, row)
			}
			s.ObservedCount = uint32(len(s.Rows))
		}
		return s, err
	})
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsProcessMetrics(ctx, m, f, processConsentFixture(m), processSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsNetwork(ctx, m, f, networkConsentFixture(m), func(ctx context.Context, generation, grant string, at time.Time) (windowsnetwork.Snapshot, error) {
		s, err := networkSourceFixture(ctx, generation, grant, at)
		if balance {
			row := s.Rows[0]
			for i := 1; i < 58; i++ {
				row.LocalPort++
				s.Rows = append(s.Rows, row)
			}
			s.ObservedCount = uint32(len(s.Rows))
		}
		return s, err
	})
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsServiceStartup(ctx, m, f, serviceStartupConsentFixture(m), serviceStartupSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := json.Marshal(f.WindowsInventory)
	digest := f.WindowsServiceStartup.ServicesSHA256
	startupRows := len(f.WindowsServiceStartup.Rows)
	capture := f.WindowsInventory.CollectedAt
	f, _, err = appendWindowsUpdates(ctx, m, f, updatesConsentFixture(m), updatesSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsAdapterContext(ctx, m, f, adapterConsentFixture(m), func(ctx context.Context, generation, grant string, at time.Time) (windowsadapters.Snapshot, error) {
		s, err := adapterSourceFixture(ctx, generation, grant, at)
		if balance {
			row := s.Rows[0]
			for i := 1; i < 8; i++ {
				row.IfIndex++
				row.IPv6IfIndex++
				s.Rows = append(s.Rows, row)
			}
			s.ObservedCount = uint32(len(s.Rows))
		}
		return s, err
	})
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsPatchContext(ctx, m, f, patchConsentFixture(m), patchSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err = appendWindowsSecurityPosture(ctx, m, f, securityConsentFixture(m), securitySourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	sessions := uint32(32)
	if balance {
		sessions = 2
	}
	f, raw, err := appendWindowsSessionContext(ctx, m, f, sessionConsentFixture(m), func(ctx context.Context, r windowssessions.Request) (windowssessions.Snapshot, error) {
		s, e := sessionSourceFixture(ctx, r)
		zero := uint32(0)
		s.Sessions.ObservedCount = &sessions
		s.Sessions.RetainedCount = sessions
		s.Sessions.TruncatedCount = &zero
		s.Sessions.Rows = []windowssessions.Session{}
		for i := uint32(1); i <= sessions; i++ {
			name := strings.Repeat("界", 64)
			s.Sessions.Rows = append(s.Sessions.Rows, windowssessions.Session{SessionID: i, UserName: &name, UserQuality: "observed", DomainName: &name, DomainQuality: "observed", State: "active", Protocol: "rdp"})
		}
		join := strings.Repeat("&", 256)
		s.Join = windowssessions.Join{Quality: "observed", Status: "domain", Name: &join}
		if windowssessions.Validate(s) != nil {
			t.Fatal("session source invalid")
		}
		return s, e
	})
	if err != nil {
		t.Fatal(err)
	}
	f, raw, err = appendWindowsHardwareContext(ctx, m, f, hardwareConsentFixture(m), func(ctx context.Context, r windowshardware.Request) (windowshardware.Snapshot, error) {
		s, e := hardwareSourceFixture(ctx, r)
		if balance {
			return s, e
		}
		label := strings.Repeat("&", 128)
		serial := strings.Repeat("&", 64)
		hf := windowshardware.Field{Value: &label, Quality: "observed"}
		sf := windowshardware.Field{Value: &serial, Quality: "observed"}
		s.System = windowshardware.System{Quality: "observed", Manufacturer: hf, Model: hf}
		s.Firmware = windowshardware.Firmware{Quality: "observed", Source: "Win32_BIOS", Vendor: hf, Version: hf, ReleaseDate: windowshardware.Field{Quality: "empty"}, SerialNumber: sf}
		s.Chassis = windowshardware.Chassis{Quality: "observed", Source: "Win32_SystemEnclosure", SerialNumber: sf}
		return s, e
	})
	if err != nil {
		t.Fatal(err)
	}
	f, raw, err = appendWindowsStorageContext(ctx, m, f, storageConsentFixture(m), func(ctx context.Context, r windowsstorage.Request) (windowsstorage.Snapshot, error) {
		s, err := storageSourceFixture(ctx, r)
		drive := s.Drives.Rows[0]
		for _, letter := range []string{"D:", "E:"} {
			drive.Letter = letter
			s.Drives.Rows = append(s.Drives.Rows, drive)
		}
		s.Drives.ObservedCount = len(s.Drives.Rows)
		return s, err
	})
	if err != nil {
		t.Fatal(err)
	}
	f, raw, err = appendWindowsSecurityCoverage(ctx, m, f, coverageConsentFixture(m), coverageSourceFixture)
	if err != nil {
		t.Fatal(err)
	}

	// Fill inert disclosure padding to the exact16KiB bound after reserving the
	// new disclosure. Every prior real notice remains verbatim.
	// Reserve maximum timestamp width: appending refreshes GeneratedAt and
	// RFC3339Nano omits trailing zeros. Padding must not depend on wall-clock digits.
	maxGeneratedAt := time.Now().UTC().Truncate(time.Second).Add(999999999 * time.Nanosecond)
	f.Observation.GeneratedAt = maxGeneratedAt
	beforeNotice, _ := json.Marshal(f.Observation)
	delta := len(windowsResourceContextTelemetryPrivacy) + len(windowsStorageIOTelemetryPrivacy) + 2
	if len(f.Observation.Privacy) < 16 {
		delta = len(windowsResourceContextTelemetryPrivacy) + len(windowsStorageIOTelemetryPrivacy) + 6
	}
	observationBudget := MaxWindowsObservationBytes
	if balance {
		// Larger than the ordinary VM report, without the simultaneous
		// maximum-shaped metadata of the separate envelope case.
		observationBudget = 12 * 1024
	}
	remain := observationBudget - len(beforeNotice) - delta
	for i := 0; i < 3 && remain > 0; i++ {
		n := 4096 - len(f.Observation.Privacy[i])
		if n > remain {
			n = remain
		}
		f.Observation.Privacy[i] += strings.Repeat("x", n)
		remain -= n
	}
	if remain != 0 {
		t.Fatal("fixture observation bound", remain)
	}
	f, raw, err = appendWindowsResourceContext(ctx, m, f, resourceConsentFixture(m), maximumResourceSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, raw, err = appendWindowsStorageIO(ctx, m, f, storageIOConsentFixture(m), maximumStorageIOSourceFixture)
	if err != nil {
		t.Fatal(err)
	}
	// Finish the synthetic maximum at the same width after the real append.
	// This is fixture data, not a change to runtime clocks or retry bytes.
	f.Observation.GeneratedAt = maxGeneratedAt
	raw, err = json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	observationRaw, _ := json.Marshal(f.Observation)
	if len(observationRaw) != observationBudget {
		t.Fatal("unexpected observation size", len(observationRaw))
	}
	if f.WindowsResourceContext == nil || len(f.WindowsResourceContext.Processors.Rows) != 4 {
		t.Fatal("resource clipped")
	}
	if balance {
		s := f.WindowsStorageContext
		if s == nil {
			t.Fatal("storage context omitted")
		}
		if len(s.Drives.Rows) != 3 || s.Drives.ObservedCount != 3 || len(s.Disks.Rows) != 1 || !s.Drives.Complete || !s.Disks.Complete || !s.CollectedAt.Equal(capture) {
			t.Fatalf("storage measured rows lost: drives %d/%d, disks %d/%d, startup %d", len(s.Drives.Rows), s.Drives.ObservedCount, len(s.Disks.Rows), s.Disks.ObservedCount, len(f.WindowsServiceStartup.Rows))
		}
		if rows := len(f.WindowsServiceStartup.Rows); rows == 0 || rows >= startupRows || !f.WindowsServiceStartup.Truncated {
			t.Fatal("appended data should fit by reducing the startup preview")
		}
		if len(f.WindowsVolumes.Rows) != 5 || len(f.WindowsAdapterContext.Rows) != 8 || len(f.WindowsSessionContext.Sessions.Rows) != int(sessions) {
			t.Fatalf("neighboring observed rows lost: volumes %d, adapters %d, sessions %d", len(f.WindowsVolumes.Rows), len(f.WindowsAdapterContext.Rows), len(f.WindowsSessionContext.Sessions.Rows))
		}
	}
	t.Logf("actual composed max observation frame %d/%d bytes; preview %d/%d bytes", len(raw), MaxFrameBytes, len(reservedRaw), windowsStorageIOBaseBytes)
	if f.WindowsSecurityCoverage == nil || f.WindowsHardwareContext == nil {
		t.Fatal("security coverage envelope omitted")
	}
	if f.WindowsUpdates == nil || f.WindowsPatchContext == nil || f.WindowsSecurityPosture == nil || f.WindowsSessionContext == nil {
		t.Fatal("frame fitting omitted a granted context envelope")
	}
	after, _ := json.Marshal(f.WindowsInventory)
	if len(raw) > MaxFrameBytes || !bytes.Equal(base, after) || f.WindowsServiceStartup.ServicesSHA256 != digest || !f.WindowsSessionContext.CollectedAt.Equal(capture) || *f.WindowsSessionContext.Sessions.ObservedCount != sessions || f.WindowsSessionContext.Sessions.RetainedCount+*f.WindowsSessionContext.Sessions.TruncatedCount != sessions {
		t.Fatal("budget lost original capture/binding")
	}
	if _, err = lanstore.ValidateFrame(raw, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	self := false
	for _, v := range f.WindowsProcessMetrics.Rows {
		if v.PID == 7 {
			self = true
		}
	}
	if !self {
		t.Fatal("protected self metric trimmed")
	}
}

func maximumStorageIOSourceFixture(_ context.Context, r windowsstorageio.Request) (windowsstorageio.Snapshot, error) {
	s := windowsstorageio.Empty(r, windowsstorageio.ErrUnsupported.Error())
	start, end, elapsed := r.CollectedAt, r.CollectedAt.Add(2*time.Second), uint64(2000)
	s.PerfDisk.SampleStartedAt = &start
	s.PerfDisk.SampleEndedAt = &end
	s.PerfDisk.IntervalMilliseconds = &elapsed
	return s, windowsstorageio.Validate(s)
}

func TestWindowsStorageIOComposedEnvelopeProof(t *testing.T) {
	// Same conservative v15 residual envelopes; v16 reserves2KiB before row bindings.
	total := 73472 - windowsResourceContextBaseBytes + windowsStorageIOBaseBytes + windowsstorageio.MaxBytes
	if total > MaxFrameBytes {
		t.Fatal("composition bound", total)
	}
	t.Logf("conservative composed envelope %d <= %d", total, MaxFrameBytes)
}
