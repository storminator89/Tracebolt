package windowssetupui

import (
	"context"
	"strings"
	"testing"
)

func readAdminUIFixture() (Config, Hooks) {
	return Config{Disclosure: "legacy-five", HTTPDisclosure: "legacy-http", ReadAdminDisclosure: "nineteen-full-details", ReadAdminHTTPDisclosure: "nineteen-http-details", ReadAdminSummary: "nineteen-grouped-summary", ReadAdminHTTPSummary: "explicit-plaintext-risk-summary"}, Hooks{InstallReadAdmin: func(context.Context, []byte, bool, func(string)) error { return nil }}
}

func selectedReadAdminFlow(t *testing.T) *flow {
	t.Helper()
	c, h := readAdminUIFixture()
	f := freshFlow(c, h)
	if err := f.selectBootstrap([]byte(`{"public":"fixture"}`), fixtureTrust()); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestReadAdminFreshProfileKeepsConsentUncheckedAcrossNavigation(t *testing.T) {
	f := selectedReadAdminFlow(t)
	if !f.readAdmin || f.scope || f.canInstall() || f.toggleDetails() {
		t.Fatal("fresh profile granted consent or opened review early")
	}
	if !f.next() || !f.readAdmin || f.canInstall() || f.details {
		t.Fatal("profile selection granted consent")
	}
	if !f.toggleDetails() || f.scope || f.canInstall() {
		t.Fatal("optional details granted consent")
	}
	f.scope, f.service, f.identity, f.compared = true, true, true, true
	if !f.back() || !f.readAdmin || f.scope || f.details || f.canInstall() {
		t.Fatal("back changed profile or reused consent")
	}
	if !f.next() || !f.readAdmin || f.scope || f.details || f.canInstall() {
		t.Fatal("repeat review reused consent")
	}
	f.back()
	if !f.clearSelection() || !f.readAdmin || f.scope || f.details || len(f.bootstrap) != 0 {
		t.Fatal("new bootstrap changed profile or reused consent")
	}
}

func TestReadAdminBusyAndRepeatedDetailsCannotExpandConsent(t *testing.T) {
	f := selectedReadAdminFlow(t)
	f.next()
	// Opening the full details is optional; the actual data approval is not.
	f.service, f.identity, f.compared = true, true, true
	if f.canInstall() || f.begin(opInstall, false) {
		t.Fatal("unchecked data consent admitted")
	}
	f.scope = true
	if !f.begin(opInstall, false) || f.toggleDetails() || f.begin(opInstall, false) {
		t.Fatal("busy selection changed")
	}
	if f.requestClose() || f.toggleDetails() {
		t.Fatal("cancel permitted another operation")
	}
	f.complete(context.Canceled)
	if f.toggleDetails() || f.next() || f.back() {
		t.Fatal("failed setup retried")
	}
}

func TestReadAdminReviewUsesSummaryWithOptionalExactDetails(t *testing.T) {
	c, h := readAdminUIFixture()
	if !freshFlow(c, h).readAdmin || readAdminAvailable(c, Hooks{}) {
		t.Fatal("wrong profile availability")
	}
	for _, details := range []bool{false, true} {
		shown := reviewPresentation(c, true, details)
		want, wantHTTP := c.ReadAdminSummary, c.ReadAdminHTTPSummary
		if details {
			want, wantHTTP = c.ReadAdminDisclosure, c.ReadAdminHTTPDisclosure
		}
		if shown.Disclosure != want || shown.HTTPDisclosure != wantHTTP {
			t.Fatal("wrong profile disclosure")
		}
		trust := fixtureTrust()
		if strings.Contains(reviewText(shown, trust), wantHTTP) {
			t.Fatal("HTTP warning shown for TLS")
		}
		trust.HTTPTest = true
		text := reviewText(shown, trust)
		if !strings.Contains(text, want) || !strings.Contains(text, wantHTTP) || strings.Contains(text, "legacy-five") {
			t.Fatal("scope or plaintext risk hidden")
		}
	}
	// Retain the internal earlier contract without presenting a second choice.
	if reviewProfile(c, false).Disclosure != c.Disclosure || freshFlow(Config{}, Hooks{}).readAdmin {
		t.Fatal("internal compatibility changed")
	}
	c.ReadAdminSummary = ""
	if readAdminAvailable(c, h) {
		t.Fatal("missing concise disclosure admitted")
	}
}

func TestCompactReviewKeepsExactTrustAndSeparateRiskDisclosures(t *testing.T) {
	c, _ := readAdminUIFixture()
	c.AutomaticRenewalDisclosure = "complete certificate renewal disclosure"
	c.ReadAdminDisclosure = strings.Repeat("Exact collection details. ", 30)
	trust := fixtureTrust()
	compact := reviewScreenText(c, trust, true, false)
	details := reviewScreenText(c, trust, true, true)
	for _, value := range append([]string{trust.ManagerID, trust.EnrollmentOrigin, trust.AgentOrigin}, trust.Fingerprints...) {
		if !strings.Contains(compact, value) || !strings.Contains(details, value) {
			t.Fatal("trust value hidden")
		}
	}
	if !strings.Contains(compact, "21 read scopes") || !strings.Contains(compact, "personal data or secrets") ||
		strings.Contains(compact, "plaintext") || strings.Contains(compact, "Optional renewal") ||
		strings.Contains(compact, c.ReadAdminDisclosure) || !strings.Contains(details, c.ReadAdminDisclosure) ||
		len(compact)*2 >= len(details) {
		t.Fatal("unexpected compact review")
	}
	trust.HTTPTest = true
	if got := reviewScreenText(c, trust, true, false); !strings.Contains(got, "plaintext") || !strings.Contains(got, "can be forged") {
		t.Fatal("HTTP risk hidden")
	}
	if !strings.Contains(reviewScreenText(c, trust, true, true), c.ReadAdminHTTPDisclosure) {
		t.Fatal("full HTTP disclosure inaccessible")
	}
	trust.HTTPTest, trust.AutomaticRenewal = false, true
	if !strings.Contains(reviewScreenText(c, trust, true, false), "same identity and key") ||
		!strings.Contains(reviewScreenText(c, trust, true, true), c.AutomaticRenewalDisclosure) {
		t.Fatal("renewal scope hidden")
	}
}

func TestReadAdminResourceContextHTTPConsentStartsUncheckedAndClears(t *testing.T) {
	f := selectedReadAdminFlow(t)
	f.trust.HTTPTest = true
	f.trust.EnrollmentOrigin = strings.Replace(f.trust.EnrollmentOrigin, "https://", "http://", 1)
	f.trust.AgentOrigin = strings.Replace(f.trust.AgentOrigin, "https://", "http://", 1)
	if !validTrust(f.trust) {
		t.Fatal("invalid HTTP fixture")
	}
	if !f.next() || f.scope || f.httpAcknowledged || f.canInstall() {
		t.Fatal("fresh HTTP consent granted")
	}
	f.scope, f.service, f.identity, f.compared = true, true, true, true
	if f.canInstall() {
		t.Fatal("scope approval granted plaintext approval")
	}
	f.httpAcknowledged = true
	if !f.canInstall() || !f.httpApproved() {
		t.Fatal("exact explicit approval rejected")
	}
	if !f.back() || f.scope || f.httpAcknowledged || !f.next() || f.canInstall() {
		t.Fatal("navigation reused consent")
	}
}
