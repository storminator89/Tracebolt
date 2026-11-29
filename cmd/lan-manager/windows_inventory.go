package main

import (
	"context"
	"errors"
	"localrmm/internal/enrollmentservice"
	"localrmm/internal/model"
	"localrmm/internal/windowsactionwire"
	"localrmm/internal/windowseventwire"
	"localrmm/internal/windowsfullprocesseswire"
	"localrmm/internal/windowsfullserviceswire"
	"localrmm/internal/windowsfullsoftwarewire"
	"localrmm/internal/windowshistorywire"
	"localrmm/internal/windowsnetworkcontextwire"
	"net/http"
	"sort"
	"strings"
	"time"
)

func mergedWindowsDevices(ctx context.Context, primary, windows *enrollmentservice.Service, now time.Time) ([]model.Device, error) {
	if primary == nil || windows == nil || primary == windows {
		return nil, errors.New("separate Windows source unavailable")
	}
	a, err := primary.Devices(ctx, now)
	if err != nil {
		return nil, err
	}
	b, err := windows.Devices(ctx, now)
	if err != nil {
		return nil, err
	}
	if len(a) > enrollmentservice.MaxRecords || len(b) > enrollmentservice.MaxRecords {
		return nil, errors.New("device source exceeds bound")
	}
	out := append(a, b...)
	seen := map[string]bool{}
	for _, d := range out {
		if seen[d.ID] {
			return nil, errors.New("ambiguous device identity")
		}
		seen[d.ID] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func withWindowsIngress(primary, windows http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil && r.URL != nil && (strings.HasPrefix(r.URL.Path, "/v1/windows/") || strings.HasPrefix(r.URL.Path, windowseventwire.PathPrefix) || strings.HasPrefix(r.URL.Path, windowshistorywire.PathPrefix) || strings.HasPrefix(r.URL.Path, windowsactionwire.PathPrefix)) {
			if (!windowsAgentPath(r.URL.Path)) || windows == nil {
				http.NotFound(w, r)
				return
			}
			windows.ServeHTTP(w, r)
			return
		}
		primary.ServeHTTP(w, r)
	})
}

// Explicit Windows-only routes; never forward arbitrary Linux journal/actions.
func windowsAgentPath(path string) bool {
	switch path {
	case windowsactionwire.CapabilitiesPath, windowsactionwire.PeekPath, windowsactionwire.ClaimPath, windowsactionwire.ResultPath, "/v1/windows/agent/telemetry", windowseventwire.CapabilityPath, windowseventwire.PeekPath, windowseventwire.ClaimPath, windowseventwire.ResultPath, windowseventwire.StatusPath:
		return true
	case windowshistorywire.CapabilityPath, windowshistorywire.PeekPath, windowshistorywire.ClaimPath, windowshistorywire.ResultPath, windowshistorywire.StatusPath:
		return true
	}
	return windowsfullserviceswire.ValidPath(path) ||
		windowsfullsoftwarewire.ValidPath(path) ||
		windowsfullprocesseswire.ValidPath(path) ||
		windowsnetworkcontextwire.ValidPath(path)
}
