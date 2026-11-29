package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"localrmm/internal/enrollmentstate"
	"localrmm/internal/windowsaccountupdates"
	"localrmm/internal/windowspatchcontext"
	"localrmm/internal/windowsupdates"
)

func accountUpdatesFixture(t *testing.T) (windowsEventOperatorFixture, *operatorHandler, string) {
	t.Helper()
	f := newWindowsEventOperatorFixture(t)
	h := f.server.Config.Handler.(*operatorHandler)
	return f, h, "/api/devices/" + f.snap.Approval.DeviceID + "/windows-account-updates"
}

func accountUpdatesTestReport(at time.Time) windowsaccountupdates.Report {
	return windowsaccountupdates.Report{
		SchemaVersion: windowsaccountupdates.SchemaVersion,
		CollectedAt:   at,
		History:       windowspatchcontext.History{Quality: "observed", CountExact: true, Rows: []windowspatchcontext.Entry{}},
		Cache:         windowsupdates.Cache{Quality: "observed", CountExact: true, Rows: []windowsupdates.Update{}},
	}
}

func TestWindowsAccountUpdatesSeparateHTTPSLifecycle(t *testing.T) {
	f, h, path := accountUpdatesFixture(t)
	read := func() (*http.Response, map[string]any) { return f.call(t, "GET", path, nil, "", nil) }
	disabled := httptest.NewRecorder()
	h.windowsAccountUpdatesAPI(disabled, httptest.NewRequest("GET", path, nil), f.snap.Approval.DeviceID, "")
	if disabled.Code != http.StatusNotFound {
		t.Fatal("route is not default off", disabled.Code)
	}
	h.windowsAccountUpdates = newWindowsAccountUpdates(f.service)
	if response, value := read(); response.StatusCode != http.StatusOK || value["report"] != nil || value["expiresAt"] != nil {
		t.Fatal("enabled report slot did not start empty", response.StatusCode)
	}
	if response, _ := f.call(t, "POST", path+"/request", struct{}{}, "", nil); response.StatusCode != http.StatusForbidden {
		t.Fatal("request did not enforce browser CSRF", response.StatusCode)
	}
	issue := func() string {
		response, value := f.call(t, "POST", path+"/request", struct{}{}, f.csrf, nil)
		if response.StatusCode != http.StatusCreated || value["deviceId"] != f.snap.Approval.DeviceID || value["origin"] != f.server.URL || value["expiresAt"] != f.at.Add(10*time.Minute).Format(time.RFC3339) {
			t.Fatal("request was not bound to the exact device and original lifetime", response.StatusCode)
		}
		token, ok := value["token"].(string)
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if !ok || len(token) != 43 || len(decoded) != 32 || err != nil {
			t.Fatal("request token is not canonical")
		}
		return token
	}
	oldToken, token := issue(), issue()
	if oldToken == token {
		t.Fatal("request rotation did not generate new authority")
	}
	native := accountUpdatesNativeFixture(f)
	submit := func(token string, report windowsaccountupdates.Report, ambient string) int {
		response, _ := native.call(t, "POST", windowsAccountUpdatesSubmitPath, report, "", func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Authorization", "Bearer "+token)
			if ambient != "" {
				r.Header.Set(ambient, f.server.URL)
			}
		})
		return response.StatusCode
	}
	report := accountUpdatesTestReport(f.at)
	if err := report.Validate(); err != nil {
		t.Fatal("invalid report fixture", err)
	}
	if status := submit(oldToken, report, ""); status != http.StatusUnauthorized {
		t.Fatal("replaced token remained usable", status)
	}
	for _, header := range []string{"Origin", "Cookie", "Sec-Fetch-Mode"} {
		if status := submit(token, report, header); status != http.StatusForbidden {
			t.Fatal("browser ambient authorization was admitted", header, status)
		}
	}
	if status := submit(token, accountUpdatesTestReport(f.at.Add(-time.Second)), ""); status != http.StatusBadRequest {
		t.Fatal("capture before issue was admitted", status)
	}
	if status := submit(token, report, ""); status != http.StatusNoContent {
		t.Fatal("exact foreground report rejected", status)
	}
	if status := submit(token, report, ""); status != http.StatusUnauthorized {
		t.Fatal("successful report admission was replayed", status)
	}
	if response, value := read(); response.StatusCode != http.StatusOK || value["report"] == nil || value["expiresAt"] != f.at.Add(24*time.Hour).Format(time.RFC3339) || value["token"] != nil {
		t.Fatal("original report expiry or private read shape was lost", response.StatusCode)
	}
	if _, err := f.service.Terminate(context.Background(), f.snap.InvitationID, "request_"+strings.Repeat("9", 32), f.snap.Revision, enrollmentstate.Revoked); err != nil {
		t.Fatal("fixture revocation failed", err)
	}
	if response, value := read(); response.StatusCode != http.StatusNotFound || value["report"] != nil {
		t.Fatal("revoked device report was disclosed", response.StatusCode)
	}
}

func TestWindowsAccountUpdatesTokenCannotOutliveOperatorSession(t *testing.T) {
	f, h, path := accountUpdatesFixture(t)
	h.windowsAccountUpdates = newWindowsAccountUpdates(f.service)
	response, value := f.call(t, "POST", path+"/request", struct{}{}, f.csrf, nil)
	if response.StatusCode != http.StatusCreated {
		t.Fatal("fixture request was rejected", response.StatusCode)
	}
	token, _ := value["token"].(string)
	h.auth.Logout(f.token)
	response, _ = accountUpdatesNativeFixture(f).call(t, "POST", windowsAccountUpdatesSubmitPath, accountUpdatesTestReport(f.at), "", func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set("Authorization", "Bearer "+token)
	})
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatal("token survived its original operator session", response.StatusCode)
	}
}

func accountUpdatesNativeFixture(f windowsEventOperatorFixture) operatorFixture {
	native := f.operatorFixture
	native.client = &http.Client{Transport: f.client.Transport, Timeout: f.client.Timeout}
	return native
}
