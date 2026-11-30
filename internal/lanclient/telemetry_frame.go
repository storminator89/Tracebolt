package lanclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"localrmm/internal/bundle"
	"localrmm/internal/collector"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/linuxpackages"
	"localrmm/internal/model"
	"localrmm/internal/operational"
	"localrmm/internal/packagecollector"
	"localrmm/internal/windowsadapters"
	"localrmm/internal/windowseventhealth"
	"localrmm/internal/windowshardware"
	"localrmm/internal/windowsmanaged"
	"localrmm/internal/windowsnetwork"
	"localrmm/internal/windowspatchcontext"
	"localrmm/internal/windowsprocessmetrics"
	"localrmm/internal/windowsresourcecontext"
	"localrmm/internal/windowssecurity"
	"localrmm/internal/windowssecuritycoverage"
	"localrmm/internal/windowssessions"
	"localrmm/internal/windowsstorage"
	"localrmm/internal/windowsstorageio"
	"localrmm/internal/windowsupdates"
	"localrmm/internal/windowsvolumes"
	"time"
)

type frame struct {
	WindowsStorageIO        *windowsstorageio.Snapshot             `json:"windowsStorageIO,omitempty"`
	WindowsResourceContext  *windowsresourcecontext.Snapshot       `json:"windowsResourceContext,omitempty"`
	WindowsHardwareContext  *windowshardware.Snapshot              `json:"windowsHardwareContext,omitempty"`
	WindowsStorageContext   *windowsstorage.Snapshot               `json:"windowsStorageContext,omitempty"`
	WindowsSecurityCoverage *windowssecuritycoverage.Snapshot      `json:"windowsSecurityCoverage,omitempty"`
	WindowsSessionContext   *windowssessions.Snapshot              `json:"windowsSessionContext,omitempty"`
	WindowsSecurityPosture  *windowssecurity.Snapshot              `json:"windowsSecurityPosture,omitempty"`
	SchemaVersion           string                                 `json:"schemaVersion"`
	Sequence                uint64                                 `json:"sequence"`
	Observation             bundle.Bundle                          `json:"observation"`
	Operational             *operational.Snapshot                  `json:"operational,omitempty"`
	Packages                *linuxpackages.Snapshot                `json:"packages,omitempty"`
	WindowsInventory        *windowsmanaged.Snapshot               `json:"windowsInventory,omitempty"`
	WindowsEvents           *windowseventhealth.Snapshot           `json:"windowsEvents,omitempty"`
	WindowsVolumes          *windowsvolumes.Snapshot               `json:"windowsVolumes,omitempty"`
	WindowsProcessMetrics   *windowsprocessmetrics.Snapshot        `json:"windowsProcessMetrics,omitempty"`
	WindowsNetwork          *windowsnetwork.Snapshot               `json:"windowsNetwork,omitempty"`
	WindowsServiceStartup   *windowsmanaged.ServiceStartupSnapshot `json:"windowsServiceStartup,omitempty"`
	WindowsUpdates          *windowsupdates.Snapshot               `json:"windowsUpdates,omitempty"`
	WindowsPatchContext     *windowspatchcontext.Snapshot          `json:"windowsPatchContext,omitempty"`
	WindowsAdapterContext   *windowsadapters.Snapshot              `json:"windowsAdapterContext,omitempty"`
}

// collectFrame keeps the basic bundle unchanged and collects it after operations,
// so its generated-at timestamp also bounds the operational collection start.
func collectFrame(ctx context.Context, c Config, sequence uint64, collectOperations func(context.Context, time.Time) operational.Snapshot) (frame, []byte, error) {
	return collectFrameWithCollectors(ctx, c, sequence, collectOperations, packagecollector.Collect)
}

func collectFrameWithCollectors(ctx context.Context, c Config, sequence uint64, collectOperations func(context.Context, time.Time) operational.Snapshot, collectPackages func(context.Context, string, time.Time) (linuxpackages.Snapshot, error)) (frame, []byte, error) {
	return collectFrameWithSources(ctx, c, sequence, collectOperations, collectPackages, collector.Snapshot)
}

func collectFrameWithSources(ctx context.Context, c Config, sequence uint64, collectOperations func(context.Context, time.Time) operational.Snapshot, collectPackages func(context.Context, string, time.Time) (linuxpackages.Snapshot, error), collectBasic func() model.Device) (frame, []byte, error) {
	return collectFrameWithDependencies(ctx, c, sequence, collectOperations, collectPackages, collectBasic, windowsmanaged.Collect)
}

func collectFrameWithDependencies(ctx context.Context, c Config, sequence uint64, collectOperations func(context.Context, time.Time) operational.Snapshot, collectPackages func(context.Context, string, time.Time) (linuxpackages.Snapshot, error), collectBasic func() model.Device, collectWindows windowsCollector) (frame, []byte, error) {
	if c.SchemaVersion == WindowsInventoryConfigVersion || c.SchemaVersion == WindowsRenewalConfigVersion || c.CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory {
		return collectWindowsFrame(ctx, c, sequence, collectWindows)
	}
	f := frame{SchemaVersion: FrameVersion, Sequence: sequence}
	if c.packages() && c.CollectionProfile != enrollmentcrypto.CollectionProfilePackages {
		return f, nil, ErrConfiguration
	}
	if ctx.Err() != nil {
		return f, nil, ctx.Err()
	}
	if c.managed() {
		if sequence == 0 || sequence > operational.MaxSafeInteger {
			return f, nil, ErrState
		}
		snapshot := collectOperations(ctx, time.Now().UTC())
		if ctx.Err() != nil {
			return f, nil, ctx.Err()
		}
		if operational.Validate(snapshot) != nil {
			return f, nil, ErrObservation
		}
		f.SchemaVersion, f.Operational = FrameOperationalVersion, &snapshot
		if c.packages() {
			bounded, err := operational.TrimForPackageFrame(snapshot)
			if err != nil {
				return f, nil, ErrObservation
			}
			packages, err := collectPackages(ctx, bounded.GenerationID, bounded.CollectedAt)
			if ctx.Err() != nil {
				return f, nil, ctx.Err()
			}
			if err != nil || linuxpackages.Validate(packages) != nil || packages.GenerationID != bounded.GenerationID || !packages.CollectedAt.Equal(bounded.CollectedAt) {
				return f, nil, ErrObservation
			}
			f.SchemaVersion, f.Operational, f.Packages = FramePackagesVersion, &bounded, &packages
		}
	}
	raw, err := bundle.Encode(collectBasic())
	if ctx.Err() != nil {
		return f, nil, ctx.Err()
	}
	if err != nil || json.Unmarshal(raw, &f.Observation) != nil {
		return f, nil, ErrObservation
	}
	body, err := json.Marshal(f)
	if err != nil || len(body) > MaxFrameBytes {
		return f, nil, ErrObservation
	}
	if f.Operational != nil && stale(f, time.Now().UTC()) {
		return f, nil, ErrObservation
	}
	if _, err := decodeFrameForConfig(body, sequence, c); err != nil {
		return f, nil, ErrObservation
	}
	return f, body, nil
}

func decodeFrame(raw []byte, sequence uint64) (frame, error) {
	return decodeFrameForConfig(raw, sequence, Config{SchemaVersion: ConfigVersion})
}
func decodeFrameForConfig(raw []byte, sequence uint64, c Config) (frame, error) {
	var f frame
	if len(raw) == 0 || len(raw) > MaxFrameBytes || rejectDuplicateJSON(raw) != nil {
		return f, ErrState
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return f, ErrState
	}
	want := 3
	if c.operational() || c.complete() || c.windowsInventory() {
		want = 4
	} else if c.packages() {
		want = 5
	}
	if c.windowsInventory() {
		for _, key := range [...]string{
			"windowsEvents", "windowsVolumes", "windowsProcessMetrics",
			"windowsNetwork", "windowsServiceStartup", "windowsUpdates",
			"windowsSessionContext", "windowsHardwareContext", "windowsStorageContext",
			"windowsSecurityCoverage", "windowsResourceContext", "windowsStorageIO",
			"windowsSecurityPosture", "windowsPatchContext", "windowsAdapterContext",
		} {
			if len(fields[key]) > 0 {
				want++
			}
		}
	}
	if len(fields) != want {
		return f, ErrState
	}
	for _, key := range []string{"schemaVersion", "sequence", "observation"} {
		if len(fields[key]) == 0 || bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			return f, ErrState
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil || d.Decode(new(any)) != io.EOF {
		return f, ErrState
	}
	if c.SchemaVersion == WindowsInventoryConfigVersion || c.SchemaVersion == WindowsRenewalConfigVersion || c.CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory {
		if validateWindowsFrame(f, fields, c) != nil {
			return f, ErrState
		}
	} else if f.WindowsInventory != nil || f.WindowsEvents != nil || f.WindowsVolumes != nil || f.WindowsProcessMetrics != nil || f.WindowsNetwork != nil || f.WindowsServiceStartup != nil || f.WindowsUpdates != nil || f.WindowsAdapterContext != nil || f.WindowsPatchContext != nil || f.WindowsSecurityPosture != nil || f.WindowsSessionContext != nil || f.WindowsHardwareContext != nil || f.WindowsStorageContext != nil || f.WindowsSecurityCoverage != nil || f.WindowsResourceContext != nil {
		return f, ErrState
	} else if c.operational() || c.complete() {
		if f.Packages != nil || f.SchemaVersion != FrameOperationalVersion || f.Sequence == 0 || f.Sequence > operational.MaxSafeInteger || (c.CollectionProfile != operational.CollectionProfile && !c.complete()) || f.Operational == nil || len(fields["operational"]) > operational.MaxSnapshotBytes || exactOperationalJSON(fields["operational"]) != nil || operational.Validate(*f.Operational) != nil || f.Observation.Platform != "linux" || f.Operational.CollectedAt.After(f.Observation.GeneratedAt) {
			return f, ErrState
		}
	} else if c.packages() {
		if c.CollectionProfile != enrollmentcrypto.CollectionProfilePackages || f.SchemaVersion != FramePackagesVersion || f.Sequence == 0 || f.Sequence > operational.MaxSafeInteger || f.Operational == nil || f.Packages == nil || f.Observation.Platform != "linux" || exactPackageFrameJSON(raw) != nil || len(fields["observation"]) > MaxPackageObservationBytes || len(fields["operational"]) > operational.MaxPackageFrameSnapshotBytes || operational.Validate(*f.Operational) != nil || f.Operational.CollectedAt.After(f.Observation.GeneratedAt) {
			return f, ErrState
		}
		d := f.Observation.Observation
		for _, at := range []time.Time{d.CPU.CollectedAt, d.Memory.CollectedAt, d.Disk.CollectedAt} {
			if at.After(d.LastSeen) {
				return f, ErrState
			}
		}
		for _, evidence := range d.Evidence {
			if evidence.CollectedAt.After(d.LastSeen) {
				return f, ErrState
			}
		}
		p, err := linuxpackages.Decode(fields["packages"])
		if err != nil || p.GenerationID != f.Operational.GenerationID || !p.CollectedAt.Equal(f.Operational.CollectedAt) {
			return f, ErrState
		}
		op, err := json.Marshal(f.Operational)
		if err != nil || len(op) > operational.MaxPackageFrameSnapshotBytes {
			return f, ErrState
		}
		canonical, err := json.Marshal(f)
		if err != nil || len(canonical) > MaxFrameBytes || len(f.Observation.Version) == 0 || len(f.Observation.Version) > 64 || len(f.Observation.Architecture) == 0 || len(f.Observation.Architecture) > 32 || len(f.Observation.Privacy) > 16 {
			return f, ErrState
		}
	} else if f.SchemaVersion != FrameVersion || f.Operational != nil || f.Packages != nil {
		return f, ErrState
	}
	if f.Sequence != sequence || f.Observation.SchemaVersion != bundle.SchemaVersion || f.Observation.Product != "Tracebolt" || f.Observation.Platform != f.Observation.Observation.Platform || f.Observation.Scope != "single-read-only-local-observation" {
		return f, ErrState
	}
	if e := bundle.ValidateObservation(f.Observation.Observation); e != nil {
		return f, ErrState
	}
	encoded, e := json.Marshal(f.Observation)
	if e != nil || len(encoded) > bundle.MaxBytes || (c.packages() && len(encoded) > MaxPackageObservationBytes || c.windowsInventory() && len(encoded) > MaxWindowsObservationBytes) {
		return f, ErrState
	}
	return f, nil
}
func stale(f frame, now time.Time) bool {
	d := f.Observation.Observation
	times := []time.Time{f.Observation.GeneratedAt, d.LastSeen, d.CPU.CollectedAt, d.Memory.CollectedAt, d.Disk.CollectedAt}
	if f.Operational != nil {
		times = append(times, f.Operational.CollectedAt)
	}
	if f.Packages != nil {
		times = append(times, f.Packages.CollectedAt)
	}
	if f.WindowsInventory != nil {
		times = append(times, f.WindowsInventory.CollectedAt)
	}
	if f.WindowsEvents != nil {
		times = append(times, f.WindowsEvents.CollectedAt)
	}
	if f.WindowsVolumes != nil {
		times = append(times, f.WindowsVolumes.CollectedAt)
	}
	if f.WindowsProcessMetrics != nil {
		times = append(times, f.WindowsProcessMetrics.CollectedAt)
	}
	if f.WindowsNetwork != nil {
		times = append(times, f.WindowsNetwork.CollectedAt)
	}
	if f.WindowsServiceStartup != nil {
		times = append(times, f.WindowsServiceStartup.CollectedAt)
	}
	if f.WindowsUpdates != nil {
		times = append(times, f.WindowsUpdates.CollectedAt)
	}
	if f.WindowsSessionContext != nil {
		times = append(times, f.WindowsSessionContext.CollectedAt)
	}
	if f.WindowsHardwareContext != nil {
		times = append(times, f.WindowsHardwareContext.CollectedAt)
	}
	if f.WindowsStorageContext != nil {
		times = append(times, f.WindowsStorageContext.CollectedAt)
	}
	if f.WindowsSecurityCoverage != nil {
		times = append(times, f.WindowsSecurityCoverage.CollectedAt)
	}
	if f.WindowsResourceContext != nil {
		times = append(times, f.WindowsResourceContext.CollectedAt)
	}
	if f.WindowsSecurityPosture != nil {
		times = append(times, f.WindowsSecurityPosture.CollectedAt)
	}
	if f.WindowsPatchContext != nil {
		times = append(times, f.WindowsPatchContext.CollectedAt)
	}
	if f.WindowsAdapterContext != nil {
		times = append(times, f.WindowsAdapterContext.CollectedAt)
	}
	for _, e := range d.Evidence {
		times = append(times, e.CollectedAt)
	}
	for _, at := range times {
		if at.IsZero() || now.Sub(at) > 2*time.Minute || at.Sub(now) > 30*time.Second || at.After(f.Observation.GeneratedAt) {
			return true
		}
	}
	return false
}
