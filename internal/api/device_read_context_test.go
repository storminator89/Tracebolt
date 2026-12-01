package api

import (
	"context"
	"crypto/tls"
	"errors"
	"localrmm/internal/model"
	"localrmm/internal/operatorauth"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeviceReadsFollowRequestAndSessionLifetime(t *testing.T) {
	o, auth := namedOperatorFixture(t)
	h := o.server.Config.Handler
	session, err := auth.LoginNamed(t.Context(), "127.0.0.1", "reader", operatorFixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	type requestMarker struct{}
	makeRequest := func(ctx context.Context, method, path string, signedIn bool) *http.Request {
		ctx = context.WithValue(ctx, requestMarker{}, "fixture")
		r := httptest.NewRequestWithContext(ctx, method, o.server.URL+path, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
		if signedIn {
			r.AddCookie(&http.Cookie{Name: operatorauth.CookieName, Value: session.Token})
		}
		return r
	}
	setProvider := func(f func(context.Context) ([]model.Device, error)) {
		o.app.mu.Lock()
		defer o.app.mu.Unlock()
		o.app.lanDevices = f
	}
	devices := []model.Device{{ID: namedDeviceID}}
	called := 0
	setProvider(func(ctx context.Context) ([]model.Device, error) {
		called++
		deadline, ok := ctx.Deadline()
		if ctx.Value(requestMarker{}) != "fixture" || !ok || !deadline.Equal(session.ExpiresAt) {
			t.Error("device provider did not receive request values and session deadline")
		}
		return devices, nil
	})
	for _, tc := range []struct {
		method, path string
		signedIn     bool
		want         int
		reads        int
	}{
		{http.MethodGet, "/api/devices", false, http.StatusUnauthorized, 0},
		{http.MethodPost, "/api/lan/agents/approve", true, http.StatusForbidden, 0},
		{http.MethodGet, "/api/devices", true, http.StatusOK, 1},
		{http.MethodGet, "/api/overview", true, http.StatusOK, 2},
		{http.MethodGet, "/api/devices/" + namedDeviceID, true, http.StatusOK, 3},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, makeRequest(t.Context(), tc.method, tc.path, tc.signedIn))
		if w.Code != tc.want || called != tc.reads {
			t.Fatalf("%s %s: status=%d reads=%d; want status=%d reads=%d", tc.method, tc.path, w.Code, called, tc.want, tc.reads)
		}
		if tc.want == http.StatusOK && !strings.Contains(w.Body.String(), namedDeviceID) {
			t.Fatalf("%s: device payload missing", tc.path)
		}
	}

	setProvider(func(context.Context) ([]model.Device, error) { return nil, errors.New("fixture store failure") })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, makeRequest(t.Context(), http.MethodGet, "/api/devices", true))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "storage_error") {
		t.Fatal("live store errors must keep the existing response")
	}

	t.Run("request cancellation releases device read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		readStarted := make(chan struct{})
		setProvider(func(ctx context.Context) ([]model.Device, error) {
			close(readStarted)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-t.Context().Done():
				return nil, t.Context().Err()
			}
		})
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(w, makeRequest(ctx, http.MethodGet, "/api/devices", true))
		}()
		waitDeviceReadContext(t, readStarted)
		cancel()
		waitDeviceReadContext(t, done)
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "storage_error") {
			t.Fatalf("canceled device read became a storage error: %d", w.Code)
		}
	})
	t.Run("session end releases device read", func(t *testing.T) {
		readStarted := make(chan struct{})
		setProvider(func(ctx context.Context) ([]model.Device, error) {
			close(readStarted)
			select {
			case <-ctx.Done():
				// A completed DB snapshot may race cancellation; the response
				// still belongs to the ended session.
				return devices, nil
			case <-t.Context().Done():
				return nil, t.Context().Err()
			}
		})
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(w, makeRequest(t.Context(), http.MethodGet, "/api/overview", true))
		}()
		waitDeviceReadContext(t, readStarted)
		auth.Logout(session.Token)
		waitDeviceReadContext(t, done)
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), namedDeviceID) {
			t.Fatalf("ended session received a device view: %d", w.Code)
		}
	})
}

func waitDeviceReadContext(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("device request did not settle within the synthetic test budget")
	}
}
