package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"localrmm/internal/enrollmentclient"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Only ephemeral memory certificates are generated. No listener, enrollment,
// native storage, service, trust store or persistent identity is created.
func setupPublicBootstrapFixture(t *testing.T, profile string) (enrollmentclient.Bootstrap, string) {
	t.Helper()
	now := time.Now().UTC()
	rp, rk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rk)
	ip, ik, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ik)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Setup inert root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte("setup-root")}
	rd, err := x509.CreateCertificate(rand.Reader, rt, rt, rp, rk)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rd)
	if err != nil {
		t.Fatal(err)
	}
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Setup inert issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, SubjectKeyId: []byte("setup-issuer")}
	id, err := x509.CreateCertificate(rand.Reader, it, root, ip, rk)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := func(d []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})) }
	scheme := "https"
	ca := pemCert(rd)
	if profile == "http-test" {
		scheme = "http"
		ca = ""
	}
	b := enrollmentclient.Bootstrap{SchemaVersion: enrollmentclient.BootstrapVersion, ManagerInstanceID: "manager_" + strings.Repeat("a", 32), Profile: profile, EnrollmentOrigin: scheme + "://127.0.0.1:8443", AgentOrigin: scheme + "://127.0.0.1:8444", CollectionProfile: "windows-inventory-v1", InvitationID: "invite_" + strings.Repeat("b", 32), ServerCAPEM: ca, IssuerRootPEM: pemCert(rd), IssuerPEM: pemCert(id)}
	sum := sha256.Sum256(id)
	return b, hex.EncodeToString(sum[:])
}
func TestSetupWizardPublicBootstrapPreviewAndExplicitTransportConsent(t *testing.T) {
	for _, profile := range []string{"tls", "http-test"} {
		b, issuerDigest := setupPublicBootstrapFixture(t, profile)
		raw, _ := json.Marshal(b)
		preview, err := setupWizardPreview(raw)
		if err != nil || preview.ManagerID != b.ManagerInstanceID || preview.EnrollmentOrigin != b.EnrollmentOrigin || preview.AgentOrigin != b.AgentOrigin || preview.HTTPTest != (profile == "http-test") || preview.Fingerprints[len(preview.Fingerprints)-1] != issuerDigest {
			t.Fatal("valid public preview failed")
		}
		for _, ack := range []bool{false, true} {
			_, consent, err := setupWizardAcknowledgedBootstrap(raw, ack)
			allowed := ack == (profile == "http-test")
			if (err == nil) != allowed {
				t.Fatal("transport acknowledgement widened")
			}
			if allowed && (consent.InsecureHTTPAcknowledged != ack || validateReadSetupConsent(consent) != nil) {
				t.Fatal("coordinator consent changed")
			}
		}
		b.CollectionProfile = "basic-readonly-v1"
		other, _ := json.Marshal(b)
		if _, err := setupWizardPreview(other); err == nil {
			t.Fatal("wrong scope admitted")
		}
		injected := strings.TrimSuffix(string(raw), "}") + `,"invitationSecret":"inert-not-an-invitation"}`
		if _, err := setupWizardPreview([]byte(injected)); err == nil {
			t.Fatal("secret field admitted")
		}
	}
}

func TestSetupWizardFreshReadAdminUsesV14AndExactHTTPAcknowledgement(t *testing.T) {
	for _, profile := range []string{"tls", "http-test"} {
		b, _ := setupPublicBootstrapFixture(t, profile)
		raw, _ := json.Marshal(b)
		for _, ack := range []bool{false, true} {
			_, consent, e := setupWizardReadAdminAcknowledgedBootstrap(raw, ack)
			allowed := ack == (profile == "http-test")
			if (e == nil) != allowed {
				t.Fatal("HTTP acknowledgement widened", profile, ack)
			}
			if allowed && (consent.SchemaVersion != "tracebolt.windows-capability-consent.v14" || len(consent.Scopes) != 21 || consent.Scopes[20] != "windows-application-system-event-history-v1" || consent.InsecureHTTPAcknowledged != ack || validateReadSetupConsent(consent) != nil || readSetupReceiptVersion(consent) != 12) {
				t.Fatal("fresh setup did not select exact V14 receipt12")
			}
		}
	}
}

func TestSetupWizardPairingUsesOnlyReviewedAutomaticConfiguration(t *testing.T) {
	b, _ := setupPublicBootstrapFixture(t, "tls")
	opens, closes := 0, 0
	open := func() (io.Writer, func() error, error) {
		opens++
		return io.Discard, func() error { closes++; return nil }, nil
	}
	var calls []string
	show := func(line string) { calls = append(calls, line) }
	p, _, close, err := setupPresentation(b, show, open)
	if err != nil || p != nil || opens != 1 || close == nil || close() != nil || closes != 1 {
		t.Fatal("manual setup lost its private prompt")
	}
	b.SchemaVersion = enrollmentclient.AutomaticBootstrapVersion
	raw, _ := json.Marshal(b)
	reviewed, _, err := setupWizardReadAdminAcknowledgedBootstrap(raw, false, false)
	if err != nil || reviewed != b {
		t.Fatal("automatic bootstrap was changed or rejected")
	}
	p, _, close, err = setupPresentation(reviewed, show, open)
	if err != nil || p == nil || p.expected != b || opens != 1 || close == nil || close() != nil || closes != 1 {
		t.Fatal("automatic setup opened a console or changed its binding")
	}
	d := enrollmentclient.TrustDisplay{
		ManagerInstanceID: b.ManagerInstanceID, Profile: b.Profile,
		EnrollmentOrigin: b.EnrollmentOrigin, AgentOrigin: b.AgentOrigin,
		InvitationID: b.InvitationID, CollectionProfile: b.CollectionProfile,
		KeyFingerprint: strings.Repeat("abcd", 16), ComparisonCode: strings.Repeat("ef09", 8),
	}
	if p.display(d) != nil || len(calls) != 1 || strings.Count(calls[0], "abcd") != 16 || strings.Count(calls[0], "ef09") != 8 {
		t.Fatal("incomplete device comparison")
	}
	for _, change := range []func(*enrollmentclient.TrustDisplay){
		func(d *enrollmentclient.TrustDisplay) { d.HTTPTest = true },
		func(d *enrollmentclient.TrustDisplay) { d.Profile = "http-test" },
		func(d *enrollmentclient.TrustDisplay) { d.AgentOrigin += "x" },
		func(d *enrollmentclient.TrustDisplay) { d.EnrollmentOrigin += "x" },
		func(d *enrollmentclient.TrustDisplay) { d.ManagerInstanceID += "x" },
		func(d *enrollmentclient.TrustDisplay) { d.InvitationID += "x" },
		func(d *enrollmentclient.TrustDisplay) { d.CollectionProfile = "basic-readonly-v1" },
		func(d *enrollmentclient.TrustDisplay) { d.KeyFingerprint += "\nwrong" },
		func(d *enrollmentclient.TrustDisplay) { d.ComparisonCode = "bad" },
	} {
		mismatch := d
		change(&mismatch)
		if p.display(mismatch) == nil || len(calls) != 1 {
			t.Fatal("unreviewed data reached the wizard")
		}
	}
	for _, change := range []func(*enrollmentclient.Bootstrap){
		func(b *enrollmentclient.Bootstrap) { b.Profile = "http-test" },
		func(b *enrollmentclient.Bootstrap) { b.RenewalPolicy = "same-key-v1" },
	} {
		bad := b
		change(&bad)
		if _, _, _, err := setupPresentation(bad, show, open); err == nil || opens != 1 {
			t.Fatal("unsafe automatic setup")
		}
	}
}
