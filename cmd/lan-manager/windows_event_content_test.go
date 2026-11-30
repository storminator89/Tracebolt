//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"localrmm/internal/enrollmentconfig"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/lanconfig"
	"localrmm/internal/windowseventwire"
	"localrmm/internal/windowsfullprocesseswire"
	"localrmm/internal/windowsfullserviceswire"
	"localrmm/internal/windowsfullsoftwarewire"
	"localrmm/internal/windowshistorywire"
	"localrmm/internal/windowsnetworkcontextwire"
	"localrmm/internal/windowsusersoftwarewire"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWindowsAgentOuterMuxExactNamespaceIsolation(t *testing.T) {
	primary := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("fixture-route", "primary")
		w.WriteHeader(202)
	})
	windows := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("fixture-route", "windows")
		w.WriteHeader(203)
	})
	paths := []string{windowseventwire.CapabilityPath, windowseventwire.PeekPath, windowseventwire.ClaimPath, windowseventwire.ResultPath, windowseventwire.StatusPath, "/v1/windows/agent/telemetry"}
	paths = append(paths, windowshistorywire.CapabilityPath, windowshistorywire.PeekPath, windowshistorywire.ClaimPath, windowshistorywire.ResultPath, windowshistorywire.StatusPath)
	unknown := []string{windowseventwire.PathPrefix, windowseventwire.PeekPath + "/", windowseventwire.PathPrefix + "unknown", windowshistorywire.CapabilityPath + "/", "/v1/windows/agent/journal", "/v1/windows/agent/actions"}
	for _, prefix := range []string{windowsfullserviceswire.PathPrefix, windowsfullsoftwarewire.PathPrefix, windowsfullprocesseswire.PathPrefix, windowsnetworkcontextwire.PathPrefix, windowsusersoftwarewire.PathPrefix} {
		for _, operation := range []string{"scope", "chunk", "failure"} {
			paths = append(paths, prefix+operation)
		}
		unknown = append(unknown, prefix, prefix+"scope/extra")
	}
	// These are the endpoint protocol's actual operation names, independent of
	// the classifier. Do not generate the expectations from its own allowlist.
	relays := []struct {
		prefix     string
		operations []string
	}{
		{"/v1/windows-update-jobs/", []string{"poll", "readiness-claim", "install-claim", "download-claim", "retire-claim", "report"}},
		{"/v1/windows-software-jobs/", []string{"poll", "readiness-claim", "install-claim", "report"}},
		{"/v1/windows-managed-msi/", []string{"poll", "chunk", "report"}},
	}
	for _, relay := range relays {
		for _, operation := range relay.operations {
			paths = append(paths, relay.prefix+operation)
		}
		unknown = append(unknown, relay.prefix, relay.prefix[:len(relay.prefix)-1], relay.prefix+"poll/extra", relay.prefix+"other")
	}
	for _, path := range paths {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			w := httptest.NewRecorder()
			withWindowsIngress(primary, windows).ServeHTTP(w, httptest.NewRequest(method, "https://manager.test"+path, nil))
			if w.Code != 203 || w.Header().Get("fixture-route") != "windows" {
				t.Fatal("exact Windows path not routed to authenticating ingress", path, method)
			}
		}
		w := httptest.NewRecorder()
		withWindowsIngress(primary, nil).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://manager.test"+path, nil))
		if w.Code != 404 || w.Header().Get("fixture-route") != "" {
			t.Fatal("disabled Windows scope fell through to primary", path)
		}
	}
	for _, path := range unknown {
		w := httptest.NewRecorder()
		withWindowsIngress(primary, windows).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://manager.test"+path, nil))
		if w.Code != 404 || w.Header().Get("fixture-route") != "" {
			t.Fatal("unknown Windows route escaped explicit allowlist", path)
		}
	}
	for _, path := range []string{"/v1/agent/telemetry", "/v3/agent/journal/peek", "/v3/agent/actions/peek"} {
		w := httptest.NewRecorder()
		withWindowsIngress(primary, windows).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://manager.test"+path, nil))
		if w.Code != 202 || w.Header().Get("fixture-route") != "primary" {
			t.Fatal("Linux namespace routed into Windows scope", path)
		}
	}
}

func TestWindowsEventPreparedRuntimeRequiresIndependentScopeAndAuthentication(t *testing.T) {
	for _, profile := range []string{lanconfig.TLS, lanconfig.HTTPTest} {
		t.Run(profile, func(t *testing.T) {
			m, enrolled, configPath := guidedFixture(t, profile)
			p, err := prepareWithEnrollment(m, &enrolled)
			if err != nil {
				t.Fatal(err)
			}
			if p.windowsMaintenance != nil {
				t.Fatal("Windows manager scope enabled without configuration")
			}
			p.close()
			m.Config.WindowsInventoryEnabled = true
			enrolled, err = enrollmentconfig.Load(configPath, m, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			p, err = prepareWithEnrollment(m, &enrolled)
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()
			if p.windowsMaintenance == nil || p.windowsMaintenance.Binding().CollectionProfile != enrollmentcrypto.CollectionProfileWindowsInventory || p.windowsMaintenance.WindowsEventCache() == nil {
				t.Fatal("Windows runtime did not configure its isolated ephemeral cache")
			}
			if err := p.windowsMaintenance.MaintainWindowsEventContent(context.Background(), p.windowsMaintenance.Now()); err != nil {
				t.Fatal("prepared Windows metadata maintenance", err)
			}
			for _, path := range []string{windowseventwire.CapabilityPath, windowseventwire.PeekPath, windowseventwire.ClaimPath, windowseventwire.ResultPath, windowseventwire.StatusPath} {
				r := httptest.NewRequest(http.MethodPost, m.Config.AgentOrigin+path, bytes.NewBufferString("{}"))
				r.RequestURI = path
				r.Header.Set("Content-Type", "application/json")
				if profile == lanconfig.TLS {
					r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
				} else {
					r.TLS = nil
				}
				w := httptest.NewRecorder()
				p.agent.ServeHTTP(w, r)
				if w.Code != 403 {
					t.Fatal("real prepared Windows route bypassed authentication or was unreachable", path, w.Code, w.Body.String())
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := runWindowsEventMaintenance(ctx, p.windowsMaintenance, nil); err != nil {
				t.Fatal("configured loop did not stop cleanly", err)
			}
		})
	}
}

func TestPreparedWindowsRelayRoutesKeepWindowsAuthority(t *testing.T) {
	for _, profile := range []string{lanconfig.TLS, lanconfig.HTTPTest} {
		t.Run(profile, func(t *testing.T) {
			m, enrolled, configPath := guidedFixture(t, profile)
			for _, enabled := range []bool{false, true} {
				m.Config.WindowsInventoryEnabled = enabled
				if enabled {
					var err error
					enrolled, err = enrollmentconfig.Load(configPath, m, time.Now().UTC())
					if err != nil {
						t.Fatal(err)
					}
				}
				p, err := prepareWithEnrollment(m, &enrolled)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := p.close(); err != nil {
						t.Error("manager cleanup failed", err)
					}
				})
				for _, c := range []struct {
					path, code string
					status     int
				}{
					{"/v1/windows-update-jobs/poll", "windows_update_jobs_not_configured", 404},
					{"/v1/windows-software-jobs/poll", "windows_software_jobs_not_configured", 404},
					{"/v1/windows-managed-msi/poll", "windows_managed_msi_not_configured", 404},
					{windowsusersoftwarewire.PathPrefix + "scope", "agent_unauthorized", 403},
				} {
					r := httptest.NewRequest(http.MethodPost, m.Config.AgentOrigin+c.path, bytes.NewBufferString("{}"))
					r.RequestURI = c.path
					r.Header.Set("Content-Type", "application/json")
					if profile == lanconfig.TLS {
						r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
					}
					w := httptest.NewRecorder()
					p.agent.ServeHTTP(w, r)
					if !enabled {
						if w.Code != 404 || w.Body.String() != "404 page not found\n" {
							t.Fatalf("disabled Windows path reached an ingress: %s %d %q", c.path, w.Code, w.Body.String())
						}
						continue
					}
					if w.Code != c.status || !bytes.Contains(w.Body.Bytes(), []byte(`"`+c.code+`"`)) {
						t.Fatalf("wrong route or authority for %s: %d %q", c.path, w.Code, w.Body.String())
					}
				}
				p.close()
			}
		})
	}
}
