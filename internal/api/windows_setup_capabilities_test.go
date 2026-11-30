package api

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"localrmm/internal/enrollmentservice"
	"localrmm/internal/windowssetup"
)

func TestWindowsSetupCapabilitiesExactPublicGuardedTLSContract(t *testing.T) {
	// Drive the advertised endpoints using the client-side protocol definitions,
	// independently of the server's route selection.
	for _, expected := range []func(string, string, string) windowssetup.Capabilities{
		windowssetup.Expected, windowssetup.ExpectedReadAdmin, windowssetup.ExpectedReadAdminV2,
		windowssetup.ExpectedReadAdminV3, windowssetup.ExpectedReadAdminV4, windowssetup.ExpectedReadAdminV5,
		windowssetup.ExpectedReadAdminV6, windowssetup.ExpectedReadAdminV7, windowssetup.ExpectedReadAdminV8,
		windowssetup.ExpectedReadAdminV9, windowssetup.ExpectedReadAdminV10,
	} {
		base := downloadFixtureBootstrap()
		base.Profile = "tls"
		base.EnrollmentOrigin = "https://127.0.0.1:8787"
		base.AgentOrigin = "https://127.0.0.1:8788"
		base.CollectionProfile = "windows-inventory-v1"
		path, err := windowssetup.CapabilityPath(expected(base.ManagerInstanceID, base.EnrollmentOrigin, base.AgentOrigin))
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			kind   string
			status int
			code   string
		}{
			{"exact", 200, ""}, {"http", 200, ""},
			{"wrong-host", 403, "invalid_host"}, {"missing-tls", 403, "tls_required"}, {"old-tls", 403, "tls_required"},
			{"disabled", 404, "windows_setup_unavailable"}, {"disabled-post", 404, "windows_setup_unavailable"}, {"post", 405, "method_not_allowed"},
			{"body", 400, "invalid_bootstrap_framing"}, {"cookie", 400, "invalid_bootstrap_headers"},
			{"authorization", 400, "invalid_bootstrap_headers"}, {"forwarded", 400, "invalid_bootstrap_headers"},
			{"query", 400, "invalid_path"}, {"escaped", 400, "invalid_path"}, {"limit", 429, "bootstrap_busy"},
		} {
			t.Run(strings.TrimPrefix(path, "/v1/windows/")+"/"+tc.kind, func(t *testing.T) {
				b := base
				h := &operatorHandler{authority: "127.0.0.1:8787", origin: b.EnrollmentOrigin, windowsEnrollment: &operatorHandler{enrollment: &enrollmentservice.Service{}, enrollmentBootstrap: b}}
				r := httptest.NewRequest(http.MethodGet, h.origin+path, nil)
				r.RemoteAddr = "127.0.0.1:1234"
				r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
				switch tc.kind {
				case "wrong-host":
					r.Host = "wrong.example"
				case "missing-tls":
					r.TLS = nil
				case "old-tls":
					r.TLS.Version = tls.VersionTLS12
				case "http":
					h.insecureHTTPTest = true
					r.TLS = nil
					b.Profile = "http-test"
					b.EnrollmentOrigin = "http://127.0.0.1:8787"
					b.AgentOrigin = "http://127.0.0.1:8788"
					h.origin = b.EnrollmentOrigin
					h.windowsEnrollment.enrollmentBootstrap = b
					r.URL.Scheme = "http"
				case "disabled", "disabled-post":
					h.windowsEnrollment = nil
					if tc.kind == "disabled-post" {
						r.Method = http.MethodPost
					}
				case "post":
					r.Method = "POST"
				case "body":
					r.Body = http.NoBody
					r.ContentLength = 1
				case "cookie":
					r.Header.Set("Cookie", "fixture")
				case "authorization":
					r.Header.Set("Authorization", "fixture")
				case "forwarded":
					r.Header.Set("Forwarded", "for=127.0.0.1")
				case "query":
					r.URL.RawQuery = "x=1"
				case "escaped":
					r.URL.RawPath = strings.Replace(path, "setup", "%73etup", 1)
				case "limit":
					for i := 0; i < 30; i++ {
						h.ServeHTTP(httptest.NewRecorder(), r)
					}
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("status %d, want %d", w.Code, tc.status)
				}
				if tc.code != "" {
					var result struct{ Error struct{ Code string } }
					if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Error.Code != tc.code {
						t.Fatalf("error code %q, want %q (decode error: %v)", result.Error.Code, tc.code, err)
					}
					return
				}
				want, err := json.Marshal(expected(b.ManagerInstanceID, b.EnrollmentOrigin, b.AgentOrigin))
				if err != nil {
					t.Fatal(err)
				}
				if string(want) != w.Body.String() || w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("wrong public contract")
				}
				if strings.Contains(w.Body.String(), "invitation") {
					t.Fatal("invitation exposed")
				}
			})
		}
	}
}
func TestWindowsSetupCapabilitiesUnadvertisedPathsFallThrough(t *testing.T) {
	web := t.TempDir()
	const shell = "synthetic app shell"
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte(shell), 0600); err != nil {
		t.Fatal(err)
	}
	h := &operatorHandler{authority: "127.0.0.1:8787", origin: "https://127.0.0.1:8787", app: &Server{web: web}}
	for _, path := range []string{windowssetup.ReadAdminCapabilitiesPath + "-v9999", windowssetup.ReadAdminCapabilitiesPathV10 + "/extra"} {
		r := httptest.NewRequest(http.MethodGet, h.origin+path, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Body.String() != shell {
			t.Errorf("%s: expected ordinary UI fallback, got %d %q", path, w.Code, w.Body.String())
		}
	}
}

func TestWindowsSetupCapabilitiesAbsentOnDeveloper(t *testing.T) {
	if request(setup(t), http.MethodGet, windowssetup.CapabilitiesPath, "", nil).Code != 404 {
		t.Fatal("developer exposes setup capability")
	}
}
