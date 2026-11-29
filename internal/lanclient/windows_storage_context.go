package lanclient

import (
	"context"

	"encoding/json"
	"localrmm/internal/windowsadapters"
	"localrmm/internal/windowspatchcontext"
	"localrmm/internal/windowssessions"
	"localrmm/internal/windowsstorage"
	"localrmm/internal/windowsupdates"
	"time"
)

type storageContextCollector func(context.Context, windowsstorage.Request) (windowsstorage.Snapshot, error)

func validStorageContextConsent(c windowsstorage.Consent, binding string) bool {
	_, e := windowsstorage.EncodeConsent(c, binding)
	return e == nil && c.Enabled
}
func sameStorageContextConsent(read func() (windowsstorage.Consent, bool), c windowsstorage.Consent, binding string) bool {
	if read == nil {
		return false
	}
	v, ok := read()
	return ok && v == c && validStorageContextConsent(v, binding)
}
func appendWindowsStorageContext(ctx context.Context, m Material, f frame, c windowsstorage.Consent, collect storageContextCollector) (frame, []byte, error) {
	if ctx == nil || !m.config.windowsInventory() || f.WindowsInventory == nil || !validStorageContextConsent(c, m.binding) || collect == nil {
		return frame{}, nil, ErrConfiguration
	}
	if e := ctx.Err(); e != nil {
		return frame{}, nil, e
	}
	s, e := collect(ctx, windowsstorage.Request{Consent: c, SenderBinding: m.binding, GenerationID: f.WindowsInventory.GenerationID, CollectedAt: f.WindowsInventory.CollectedAt})
	if ctx.Err() != nil {
		return frame{}, nil, ctx.Err()
	}
	if e != nil || windowsstorage.ValidateBinding(s, f.WindowsInventory.GenerationID, c.GrantID, f.WindowsInventory.CollectedAt) != nil {
		return frame{}, nil, ErrObservation
	}
	f.SchemaVersion = FrameWindowsStorageContextVersion
	f.WindowsStorageContext = &s
	f.Observation.GeneratedAt = time.Now().UTC()
	f.Observation.Privacy = append(append([]string{}, f.Observation.Privacy...), windowsstorage.TelemetryPrivacy)
	b, e := marshalWindowsComposedFrame(ctx, &f)
	for e == nil && len(b) > MaxFrameBytes {
		if len(f.WindowsStorageContext.Disks.Rows) > 0 || len(f.WindowsStorageContext.Drives.Rows) > 0 {
			raw, _ := json.Marshal(f.WindowsStorageContext)
			v, err := windowsstorage.FitBudget(*f.WindowsStorageContext, len(raw)-1)
			if err != nil {
				return frame{}, nil, ErrObservation
			}
			f.WindowsStorageContext = &v
		} else if f.WindowsSessionContext != nil && len(f.WindowsSessionContext.Sessions.Rows) > 0 {
			raw, _ := json.Marshal(f.WindowsSessionContext)
			v, err := windowssessions.FitBudget(*f.WindowsSessionContext, len(raw)-1)
			if err != nil {
				return frame{}, nil, ErrObservation
			}
			f.WindowsSessionContext = &v
		} else if !trimWindowsUpdateSibling(ctx, &f) {
			switch {
			case f.WindowsPatchContext != nil && len(f.WindowsPatchContext.History.Rows) > 0:
				raw, _ := json.Marshal(f.WindowsPatchContext)
				v, err := windowspatchcontext.FitBudget(*f.WindowsPatchContext, len(raw)-1)
				if err != nil {
					return frame{}, nil, ErrObservation
				}
				f.WindowsPatchContext = &v
			case f.WindowsUpdates != nil && len(f.WindowsUpdates.Rows) > 0:
				raw, _ := json.Marshal(f.WindowsUpdates)
				v, err := windowsupdates.FitBudget(*f.WindowsUpdates, len(raw)-1)
				if err != nil {
					return frame{}, nil, ErrObservation
				}
				f.WindowsUpdates = &v
			case f.WindowsAdapterContext != nil && len(f.WindowsAdapterContext.Rows) > 0:
				raw, _ := json.Marshal(f.WindowsAdapterContext)
				v, err := windowsadapters.FitBudget(*f.WindowsAdapterContext, len(raw)-1)
				if err != nil {
					return frame{}, nil, ErrObservation
				}
				f.WindowsAdapterContext = &v
			default:
				return frame{}, nil, ErrObservation
			}
		}
		b, e = json.Marshal(f)
	}
	if e != nil || len(b) > MaxFrameBytes || stale(f, time.Now().UTC()) {
		return frame{}, nil, ErrObservation
	}
	if _, e = decodeFrameForConfig(b, f.Sequence, m.config); e != nil {

		return frame{}, nil, e
	}
	return f, b, nil
}
func validateWindowsStorageContextFrame(f frame, fields map[string]json.RawMessage) error {
	if f.SchemaVersion != FrameWindowsStorageContextVersion && f.SchemaVersion != FrameWindowsSecurityCoverageVersion && f.SchemaVersion != FrameWindowsResourceContextVersion && f.SchemaVersion != FrameWindowsStorageIOVersion {
		if f.WindowsStorageContext != nil || len(fields["windowsStorageContext"]) != 0 {
			return ErrState
		}
		return nil
	}
	if (f.SchemaVersion == FrameWindowsSecurityCoverageVersion || (f.SchemaVersion == FrameWindowsResourceContextVersion || f.SchemaVersion == FrameWindowsStorageIOVersion)) && f.WindowsStorageContext == nil && len(fields["windowsStorageContext"]) == 0 {
		return nil
	}
	if f.WindowsStorageContext == nil || f.WindowsInventory == nil {
		return ErrState
	}
	s, e := windowsstorage.Decode(fields["windowsStorageContext"])
	if e != nil || windowsstorage.ValidateBinding(s, f.WindowsInventory.GenerationID, s.GrantID, f.WindowsInventory.CollectedAt) != nil || s.CollectedAt.After(f.Observation.GeneratedAt) {
		return ErrState
	}
	if f.WindowsHardwareContext != nil && s.GrantID == f.WindowsHardwareContext.GrantID || f.WindowsSessionContext != nil && s.GrantID == f.WindowsSessionContext.GrantID || f.WindowsSecurityPosture != nil && s.GrantID == f.WindowsSecurityPosture.GrantID || f.WindowsEvents != nil && s.GrantID == f.WindowsEvents.GrantID || f.WindowsVolumes != nil && s.GrantID == f.WindowsVolumes.GrantID || f.WindowsProcessMetrics != nil && s.GrantID == f.WindowsProcessMetrics.GrantID || f.WindowsNetwork != nil && s.GrantID == f.WindowsNetwork.GrantID || f.WindowsServiceStartup != nil && s.GrantID == f.WindowsServiceStartup.GrantID || f.WindowsUpdates != nil && s.GrantID == f.WindowsUpdates.GrantID || f.WindowsAdapterContext != nil && s.GrantID == f.WindowsAdapterContext.GrantID || f.WindowsPatchContext != nil && s.GrantID == f.WindowsPatchContext.GrantID {
		return ErrState
	}
	return nil
}
