package windowsvolumes

import (
	"context"
	"errors"
	"io"
	"sort"
	"strconv"
	"time"
)

const collectionBudget = 5 * time.Second

// cursor owns a native enumeration handle. All calls are synchronous; context
// cancellation and the budget are checked between calls, never by abandoning a
// goroutine/handle. Windows volume APIs cannot preempt an in-flight OS call.
type cursor interface {
	Next(context.Context) (string, error)
	DriveType(context.Context, string) (string, error)
	Capacity(context.Context, string) (uint64, uint64, uint64, error)
	Close() error
}
type opener func(context.Context) (cursor, error)

func reason(err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return ErrDenied.Error()
	case errors.Is(err, ErrUnsupported):
		return ErrUnsupported.Error()
	case errors.Is(err, ErrMetadata):
		return ErrMetadata.Error()
	case errors.Is(err, ErrDriveType):
		return ErrDriveType.Error()
	case errors.Is(err, context.Canceled):
		return context.Canceled.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	default:
		return ErrUnavailable.Error()
	}
}
func collectUsing(ctx context.Context, generation string, c Consent, binding string, open opener, now func() time.Time) (Snapshot, error) {
	if ctx == nil || open == nil || now == nil || !validGeneration(generation) {
		return Snapshot{}, ErrInvalid
	}
	if _, err := EncodeConsent(c, binding); err != nil || !c.Enabled {
		return Snapshot{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{SchemaVersion: SchemaVersion, Scope: Scope, GrantID: c.GrantID, GenerationID: generation, CollectedAt: now().UTC(), Quality: "observed", Complete: true, CountExact: true, Rows: []Volume{}}
	bounded, cancel := context.WithTimeout(ctx, collectionBudget)
	defer cancel()
	fail := func(err error) {
		s.Complete = false
		s.CountExact = false
		s.Reason = reason(err)
		s.Quality = "partial"
		if s.ObservedCount == 0 {
			s.Quality = "unavailable"
			if errors.Is(err, ErrDenied) {
				s.Quality = "denied"
			}
		}
	}
	r, err := open(bounded)
	if err != nil {
		fail(err)
	} else if r == nil {
		fail(ErrUnavailable)
	} else {
		defer r.Close()
		seen := map[string]bool{}
		var ids []string
		for len(ids) < MaxNativeRows {
			if err = bounded.Err(); err != nil {
				fail(err)
				break
			}
			var id string
			id, err = r.Next(bounded)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				fail(err)
				break
			}
			if !validVolumeID(id) || seen[id] {
				fail(ErrMetadata)
				break
			}
			seen[id] = true
			ids = append(ids, id)
			s.ObservedCount++
		}
		// Exhaustion is not proven when the native row cap is reached.
		if len(ids) == MaxNativeRows {
			s.CountExact = false
		}
		// Enumeration order is unspecified. Only query drive type and capacity
		// for GUIDs that can survive the deterministic transport row limit.
		sort.Strings(ids)
		s.Rows = make([]Volume, min(len(ids), MaxRows))
		if len(ids) > MaxRows {
			s.markTruncated()
		}
		for i := range s.Rows {
			if err := ctx.Err(); err != nil {
				return Snapshot{}, err
			}
			s.Rows[i] = readVolume(bounded, r, ids[i])
		}
	}
	if err = ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	return fitRows(s, MaxBytes)
}

// Capacity errors belong to individual rows, independent of GUID enumeration.
func readVolume(ctx context.Context, r cursor, id string) Volume {
	v := Volume{VolumeID: id, DriveType: "unknown", Quality: "unavailable"}
	err := ctx.Err()
	if err == nil {
		v.DriveType, err = r.DriveType(ctx, id)
		switch v.DriveType {
		case "fixed", "removable", "cdrom", "ramdisk":
		default:
			v.DriveType = "unknown"
			if err == nil {
				err = ErrDriveType
			}
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		var total, free, available uint64
		total, free, available, err = r.Capacity(ctx, id)
		if err == nil {
			if available <= total && available <= free {
				v.Capacity = &Capacity{strconv.FormatUint(total, 10), strconv.FormatUint(free, 10), strconv.FormatUint(available, 10)}
				v.Quality = "observed"
				return v
			}
			err = ErrMetadata
		}
	}
	v.Reason = reason(err)
	if errors.Is(err, ErrDenied) {
		v.Quality = "denied"
	}
	return v
}
