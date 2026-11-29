package lanclient

import (
	"context"
	"encoding/json"

	"localrmm/internal/windowsmanaged"
)

type windowsComposedFrameBudgetKey struct{}

// marshalWindowsComposedFrame preserves room for separate sources in a fresh
// v16 report. The service-startup preview can otherwise fill the frame before
// adapters and storage are appended, leaving their observed rows with no room.
func marshalWindowsComposedFrame(ctx context.Context, f *frame) ([]byte, error) {
	body, err := json.Marshal(f)
	if err != nil || len(body) <= MaxFrameBytes || ctx.Value(windowsComposedFrameBudgetKey{}) != true {
		return body, err
	}

	startup := f.WindowsServiceStartup
	if startup == nil || len(startup.Rows) <= 1 {
		return body, nil
	}
	rawStartup, err := json.Marshal(startup)
	if err != nil {
		return nil, err
	}
	// Keep a real startup row whenever there is one. The existing per-source
	// fitters can reclaim more space when the other scopes still exceed the cap.
	minimum := *startup
	minimum.Rows = minimum.Rows[:1]
	minimum.Truncated = true
	rawMinimum, err := json.Marshal(minimum)
	if err != nil {
		return nil, err
	}
	budget := max(len(rawMinimum), len(rawStartup)-(len(body)-MaxFrameBytes))
	fitted, err := windowsmanaged.FitServiceStartupBudget(*startup, budget)
	if err != nil {
		return nil, err
	}
	f.WindowsServiceStartup = &fitted
	return json.Marshal(f)
}
