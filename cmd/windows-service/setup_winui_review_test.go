package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"localrmm/internal/enrollmentclient"
	"localrmm/internal/windowspackage"
	"localrmm/internal/windowssetupui"
)

// This exercises the bridge and the real session/parser together, not a fake
// session returning an empty snapshot. Only synthetic public data reaches the
// temporary directory. Native package loading and Windows file ACLs are
// separate gates; this source test must not contact a manager or install.
func TestWinUIExchangePublicReviewJourney(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Native temp paths can contain reparse points. Do not relax Windows
		// path policy or mistake this synthetic gate for desktop acceptance.
		t.Skip("portable source fixture; native Windows acceptance is separate")
	}
	for _, tc := range []struct {
		name, transport string
		renewable       bool
	}{{"TLS", "tls", false}, {"automatic", "tls", false}, {"renewable", "tls", true}, {"HTTP-test", "http-test", false}} {
		t.Run(tc.name, func(t *testing.T) {
			profile, issuerDigest := setupPublicBootstrapFixture(t, tc.transport)
			if tc.name == "automatic" {
				profile.SchemaVersion = enrollmentclient.AutomaticBootstrapVersion
			}
			if tc.renewable {
				profile.SchemaVersion = enrollmentclient.RenewableBootstrapVersion
				profile.RenewalPolicy = "same-key-v1"
			}
			raw, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			validPath, invalidPath := filepath.Join(dir, "synthetic-review.json"), filepath.Join(dir, "invalid.json")
			for path, content := range map[string][]byte{validPath: raw, invalidPath: []byte("{}")} {
				if err := os.WriteFile(path, content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			config := setupWizardUIConfig(windowspackage.Manifest{
				Version: "v0.0.0-fixture", SourceCommit: strings.Repeat("a", 40), Architecture: "amd64", SHA256: strings.Repeat("b", 64),
			}, nil)
			var calls atomic.Int32
			deny := func(context.Context, []byte, bool, func(string)) error {
				calls.Add(1)
				return errors.New("unexpected mutation")
			}
			backend := &winUIBackend{newSession: func() (winUISession, error) {
				return windowssetupui.NewSession(config, windowssetupui.Hooks{
					Preview: setupWizardPreview, Install: deny, InstallReadAdmin: deny, InstallRenewable: deny, InstallReadAdminRenewable: deny,
					Uninstall: func(ctx context.Context, progress func(string)) error { return deny(ctx, nil, false, progress) },
				})
			}}
			exchange := func(op string, fields map[string]any, expectedCode string) *windowssetupui.SessionSnapshot {
				t.Helper()
				if fields == nil {
					fields = make(map[string]any)
				}
				fields["op"] = op
				request, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				reply := readWinUIResponse(t, backend, string(request))
				if reply.OK != (expectedCode == "") || reply.Code != expectedCode || reply.State == nil || reply.MutationEnabled ||
					reply.State.Busy || reply.State.Attempted || reply.State.Finished || reply.State.Operation != "" {
					t.Fatalf("%s: unexpected status, mutation or operation state (code %q)", op, reply.Code)
				}
				return reply.State
			}

			if s := exchange("init", nil, ""); s.Page != "input" || s.Selected || s.Trust != nil {
				t.Fatal("unexpected launch state")
			}
			exchange("review", nil, "transition_rejected")
			if s := exchange("select", map[string]any{"path": validPath}, ""); s.Page != "input" || s.SelectedSource != "file" || !s.Selected {
				t.Fatal("profile was not selected")
			}
			s := exchange("review", nil, "")
			http := tc.transport == "http-test"
			expected, err := setupWizardPreview(raw)
			if err != nil || s.Page != "review" || !s.Selected || !s.ReadAdmin || s.Trust == nil ||
				s.Trust.ManagerID != profile.ManagerInstanceID || s.Trust.AgentOrigin != profile.AgentOrigin ||
				s.Trust.EnrollmentOrigin != profile.EnrollmentOrigin || !slices.Equal(s.Trust.Fingerprints, expected.Fingerprints) ||
				!slices.Contains(s.Trust.Fingerprints, issuerDigest) || s.Trust.HTTPTest != http || s.Trust.AutomaticPairing != (tc.name == "automatic") || s.Trust.AutomaticRenewal != tc.renewable ||
				s.Disclosure != config.ReadAdminDisclosure || (s.HTTPDisclosure != "") != http || (s.RenewalDisclosure != "") != tc.renewable {
				t.Fatal("review did not preserve the exact public trust or scope")
			}
			exchange("install", map[string]any{"scope": true, "service": true, "identity": true, "compared": true, "http": http, "renewal": tc.renewable}, "distribution_unverified")
			exchange("remove", map[string]any{"confirmed": true}, "distribution_unverified")
			if s := exchange("back", nil, ""); s.Page != "input" || !s.Selected || s.Disclosure != "" {
				t.Fatal("back did not leave review")
			}
			if s := exchange("select", map[string]any{"path": invalidPath}, "profile_invalid"); s.Selected || s.Trust != nil || s.SelectedSource != "" {
				t.Fatal("invalid replacement retained previous trust")
			}
			exchange("review", nil, "transition_rejected")
			exchange("select", map[string]any{"path": filepath.Join(dir, "missing.json")}, "file_missing")
			exchange("select", map[string]any{"path": validPath}, "")
			if s := exchange("review", nil, ""); s.Page != "review" || s.Trust == nil || calls.Load() != 0 {
				t.Fatal("review did not recover without mutation")
			}
		})
	}
}
