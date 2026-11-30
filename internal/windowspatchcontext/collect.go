package windowspatchcontext

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// All methods are synchronous. Only the owned isolated worker calls production
// sources; its process timeout bounds native calls which ignore cancellation.
type Source interface {
	SetOnline(context.Context, bool) error
	Online(context.Context) (bool, error)
	SetAutomaticUpgrade(context.Context, bool) error
	AutomaticUpgrade(context.Context) (bool, error)
	RebootRequired(context.Context) (bool, error)
	Total(context.Context) (int32, error)
	Query(context.Context, int32) (HistoryRows, error)
	Close()
}
type HistoryRows interface {
	Count(context.Context) (int32, error)
	Item(context.Context, int32) (Entry, error)
	Close()
}
type OpenSource func(context.Context) (Source, error)
type MachineSource func(context.Context) (OS, Reboot)

func CollectWithSources(ctx context.Context, req Request, open OpenSource, machine MachineSource) (Snapshot, error) {
	if ctx == nil || open == nil || machine == nil {
		return Snapshot{}, ErrInvalid
	}
	if _, e := EncodeConsent(req.Consent, req.SenderBinding); e != nil {
		return Snapshot{}, e
	}
	if !req.Consent.Enabled {
		return Snapshot{}, ErrDisabled
	}
	s := Empty(req, ErrUnavailable.Error())
	if Validate(s) != nil {
		return Snapshot{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return Snapshot{}, e
	}
	bounded, cancel := context.WithTimeout(ctx, CollectionBudget)
	defer cancel()
	s.OS, s.Reboot = machine(bounded)
	history, e := readHistory(ctx, bounded, req.CollectedAt, open, func(ctx context.Context, source Source) {
		reboot, e := source.RebootRequired(ctx)
		if e == nil {
			if reboot {
				s.Reboot.WindowsUpdate = "pending"
			} else {
				s.Reboot.WindowsUpdate = "clear"
			}
		} else if errors.Is(e, ErrDenied) {
			s.Reboot.WindowsUpdate = "denied"
		}
	})
	if e != nil {
		return Snapshot{}, e
	}
	s.History = history
	return fit(s, MaxBytes)
}

// CaptureHistory is the bounded observation without a telemetry identity.
// Its caller provides the fixed provider open operation and authenticates any
// separate report. This path does not inspect machine registry or reboot state.
func CaptureHistory(ctx context.Context, at time.Time, open OpenSource) (History, error) {
	if ctx == nil || !validTime(at) || open == nil {
		return History{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return History{}, e
	}
	bounded, cancel := context.WithTimeout(ctx, CollectionBudget)
	defer cancel()
	history, e := readHistory(ctx, bounded, at, open, nil)
	if e != nil {
		return History{}, e
	}
	if e = validateHistory(history, at); e != nil {
		return History{}, e
	}
	for ValidateHistory(history, at) != nil && len(history.Rows) > 0 {
		history.Rows = history.Rows[:len(history.Rows)-1]
		history.Truncated = true
	}
	return history, ValidateHistory(history, at)
}

func readHistory(outer, ctx context.Context, at time.Time, open OpenSource, onReady func(context.Context, Source)) (History, error) {
	history := History{Quality: "unavailable", Reason: ErrUnavailable.Error(), Rows: []Entry{}}
	finish := func(e error) (History, error) {
		if outer.Err() != nil {
			return History{}, outer.Err()
		}
		if e != nil {
			history.Reason = SafeReason(e)
			if history.Quality == "observed" {
				history.Quality = "partial"
			}
			if history.Quality == "unavailable" && errors.Is(e, ErrDenied) {
				history.Quality = "denied"
			}
		}
		history.Truncated = history.TotalCount > uint32(len(history.Rows))
		return history, nil
	}
	source, e := open(ctx)
	if source != nil {
		defer source.Close()
	}
	if e != nil {
		return finish(e)
	}
	if source == nil {
		return finish(ErrUnavailable)
	}
	if e = source.SetOnline(ctx, false); e != nil {
		return finish(e)
	}
	online, e := source.Online(ctx)
	if e != nil {
		return finish(e)
	}
	if online {
		return finish(ErrOffline)
	}
	if e = source.SetAutomaticUpgrade(ctx, false); e != nil {
		return finish(e)
	}
	upgrade, e := source.AutomaticUpgrade(ctx)
	if e != nil {
		return finish(e)
	}
	if upgrade {
		return finish(ErrOffline)
	}
	if onReady != nil {
		onReady(ctx, source)
	}
	total, e := source.Total(ctx)
	if e != nil {
		return finish(e)
	}
	if total < 0 {
		return finish(ErrMetadata)
	}
	// Total and Query are separate WUA calls. Until the bounded page and
	// the closing count agree, only the returned collection is evidence.
	history = History{Quality: "observed", Rows: []Entry{}}
	limit := min(total, int32(MaxRows))
	confirmTotal := func(returned int32) (History, error) {
		after, err := source.Total(ctx)
		if err != nil || after != total || returned != limit {
			history.Quality = "partial"
			if history.Reason == "" {
				history.Reason = ErrPartial.Error()
			}
		} else {
			history.CountExact = true
			history.TotalCount = uint32(total)
		}
		return finish(nil)
	}
	if total == 0 {
		// WUA rejects QueryHistory(0, 0); recheck without issuing a query.
		return confirmTotal(0)
	}
	rows, e := source.Query(ctx, limit)
	if rows != nil {
		defer rows.Close()
	}
	if e != nil {
		return finish(e)
	}
	if rows == nil {
		return finish(ErrUnavailable)
	}
	count, e := rows.Count(ctx)
	if e != nil {
		return finish(e)
	}
	if count < 0 || count > limit {
		return finish(ErrMetadata)
	}
	history.TotalCount = uint32(count)
	for i := int32(0); i < count; i++ {
		if e = ctx.Err(); e != nil {
			return finish(e)
		}
		row, itemErr := rows.Item(ctx, i)
		if itemErr == nil {
			row.Index = uint32(i)
			row, itemErr = normalize(row)
			if itemErr == nil && (!validEntry(row, at) || len(history.Rows) > 0 && history.Rows[len(history.Rows)-1].OccurredAt.Before(row.OccurredAt)) {
				itemErr = ErrMetadata
			}
		}
		if itemErr != nil {
			history.Quality = "partial"
			history.Reason = SafeReason(itemErr)
			continue
		}
		history.Rows = append(history.Rows, row)
	}
	return confirmTotal(count)
}
func SafeReason(e error) string {
	switch {
	case errors.Is(e, ErrDenied):
		return ErrDenied.Error()
	case errors.Is(e, ErrUnsupported):
		return ErrUnsupported.Error()
	case errors.Is(e, ErrMetadata):
		return ErrMetadata.Error()
	case errors.Is(e, ErrBounds):
		return ErrBounds.Error()
	case errors.Is(e, ErrOffline):
		return ErrOffline.Error()
	case errors.Is(e, ErrPartial):
		return ErrPartial.Error()
	case errors.Is(e, context.Canceled), errors.Is(e, context.DeadlineExceeded), errors.Is(e, ErrBudget):
		return ErrBudget.Error()
	default:
		return ErrUnavailable.Error()
	}
}
func normalize(row Entry) (Entry, error) {
	if len(row.Title) > 8192 || !utf8.ValidString(row.Title) || len(row.UpdateID) > 36 {
		return Entry{}, ErrMetadata
	}
	row.UpdateID = strings.ToLower(row.UpdateID)
	var b strings.Builder
	space := false
	for _, r := range row.Title {
		if unicode.IsSpace(r) {
			if b.Len() > 0 {
				space = true
			}
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		n := utf8.RuneLen(r)
		if space {
			n++
		}
		if b.Len()+n > MaxTitleBytes {
			row.MetadataTruncated = true
			break
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	row.Title = b.String()
	return row, nil
}
