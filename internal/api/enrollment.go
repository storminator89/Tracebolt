package api

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentissuer"
	"localrmm/internal/enrollmentservice"
	"localrmm/internal/enrollmentstate"
	"localrmm/internal/enrollmentstore"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EnrollmentBootstrap is public operator-supplied bootstrap material. It is
// delivered through the authenticated UI or exact public download; native clients must validate/pin its
// explicit trust before sending an invitation, never discover trust over HTTP.
type EnrollmentBootstrap struct {
	RenewalPolicy     string `json:"renewalPolicy,omitempty"`
	SchemaVersion     string `json:"schemaVersion"`
	ManagerInstanceID string `json:"managerInstanceId"`
	Profile           string `json:"profile"`
	EnrollmentOrigin  string `json:"enrollmentOrigin"`
	AgentOrigin       string `json:"agentOrigin"`
	CollectionProfile string `json:"collectionProfile"`
	InvitationID      string `json:"invitationId"`
	ServerCAPEM       string `json:"serverCaPem"`
	IssuerRootPEM     string `json:"issuerRootPem"`
	IssuerPEM         string `json:"issuerPem"`
}

func (h *operatorHandler) enrollmentOperator(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/enrollment" && r.Method == "GET" {
		serverNow := time.Now().UTC()
		items := []enrollmentstate.Snapshot{}
		platforms := []string{}
		recordLimit := enrollmentservice.MaxRecords
		if h.enrollment != nil {
			var e error
			serverNow = h.enrollment.Now()
			items, e = h.enrollment.Snapshots(r.Context())
			if e != nil {
				enrollmentOperatorError(w, e)
				return
			}
			platforms = enrollmentPlatforms(h.enrollment.Binding())
			recordLimit = h.enrollment.RecordLimit()
			if h.enrollment.Platform() == "darwin" {
				platforms = []string{"darwin"}
			}
		}
		response := map[string]any{"enabled": h.enrollment != nil, "schemaVersion": "tracebolt.enrollment-operator.v2", "platforms": platforms, "recordLimit": recordLimit, "items": items, "serverNow": serverNow}
		// Keep durable snapshots unchanged; this is an operator-only display hint.
		views := make([]any, 0, len(items))
		for _, item := range items {
			if enrollmentstore.IsLocalPairing(item) {
				views = append(views, struct {
					enrollmentstate.Snapshot
					RegistrationMode string `json:"registrationMode"`
				}{item, "local-pairing"})
			} else if enrollmentstore.IsSelfRegistration(item) {
				mode := "self-registration"
				if item.Platform == "windows" {
					mode = "rust-basic-self-registration"
				}
				views = append(views, struct {
					enrollmentstate.Snapshot
					RegistrationMode string `json:"registrationMode"`
				}{item, mode})
			} else {
				views = append(views, item)
			}
		}
		response["items"] = views
		if h.localPairingEnabled && h.enrollment.LocalPairingAvailable() {
			response["localPairingEnabled"] = true
		}
		response["selfRegistrationEnabled"] = h.enrollment != nil && h.enrollment.SelfClaimAvailable()
		if h.enrollment != nil && enrollmentcrypto.ManagedCollectionProfile(h.enrollment.Binding().CollectionProfile) {
			response["collectionProfile"] = h.enrollment.Binding().CollectionProfile
			response["collectionPrivacy"] = "metadata_labels_may_be_sensitive"
			if h.enrollment.Binding().CollectionProfile == enrollmentcrypto.CollectionProfilePackages {
				response["collectionPrivacy"] = "package_source_metadata_may_be_sensitive"
			}
			if h.enrollment.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
				response["collectionPrivacy"] = "complete_system_inventory_metadata_may_be_sensitive"
			}
		}
		if h.enrollment != nil && h.enrollment.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory {
			response["collectionProfile"] = enrollmentcrypto.CollectionProfileWindowsInventory
			response["collectionPrivacy"] = "windows_inventory_metadata_may_be_sensitive"
		}
		if h.enrollment != nil && h.enrollment.Platform() == "darwin" {
			response["collectionProfile"] = h.enrollment.Binding().CollectionProfile
			if h.enrollment.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileMacOSInventory {
				response["collectionPrivacy"] = "macos_inventory_metadata_may_be_sensitive"
			}
		}
		write(w, 200, response)
		return
	}
	if h.enrollment == nil {
		fail(w, 404, "enrollment_unavailable", "Enrollment is not configured.")
		return
	}
	if r.Method == "GET" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) == 5 && parts[1] == "api" && parts[2] == "enrollment" && enrollmentcrypto.ValidID(parts[3], "invite_") && parts[4] == "renewal" {
			result, e := h.enrollment.OperatorRenewal(r.Context(), parts[3])
			if e != nil {
				enrollmentOperatorError(w, e)
				return
			}
			write(w, 200, result)
			return
		}
	}
	if r.Method != "POST" {
		fail(w, 405, "method_not_allowed", "Method is unsupported.")
		return
	}
	if !h.app.authorizeJSONMutation(w, r) {
		return
	}
	if r.URL.Path == "/api/enrollment/invitations" || r.URL.Path == "/api/enrollment/automatic-bootstrap" {
		input, ok := readInvitationInput(w, r, h.enrollment.Binding().CollectionProfile)
		if !ok {
			return
		}
		if h.enrollment.Platform() == "darwin" && input.Platform != "darwin" || h.enrollment.Platform() == "" && input.Platform == "darwin" {
			fail(w, 400, "enrollment_platform_mismatch", "Platform does not match the selected enrollment domain.")
			return
		}
		if h.enrollment.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory && (input.Platform != "windows" || input.InsecureHTTPAcknowledged != h.insecureHTTPTest) {
			fail(w, 400, "windows_consent_required", "Exact Windows scope and transport acknowledgement are required.")
			return
		}
		release, ok := beginOperatorMutation(w, r)
		if !ok {
			return
		}
		defer release()
		if r.URL.Path == "/api/enrollment/automatic-bootstrap" {
			if !h.enrollment.SelfClaimAvailable() || h.insecureHTTPTest || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13 {
				fail(w, 404, "enrollment_unavailable", "TLS self-registration is not configured.")
				return
			}
			if input.Platform != h.enrollment.SelfClaimPlatform() {
				fail(w, 400, "enrollment_platform_mismatch", "Platform does not match the selected enrollment domain.")
				return
			}
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				fail(w, 503, "enrollment_unavailable", "Enrollment is unavailable.")
				return
			}
			bootstrap := h.enrollmentBootstrap
			bootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.auto.v1"
			bootstrap.InvitationID = "invite_" + hex.EncodeToString(id[:])
			write(w, 200, bootstrap)
			return
		}
		created, e := h.enrollment.CreateInvitation(r.Context(), input.RequestID, input.Platform)
		release()
		if e != nil {
			enrollmentOperatorError(w, e)
			return
		}
		bootstrap := h.enrollmentBootstrap
		bootstrap.InvitationID = created.Snapshot().InvitationID
		_, bootstrapSHA256, err := publicBootstrapBytes(bootstrap, bootstrap.InvitationID)
		if err != nil {
			fail(w, 503, "bootstrap_unavailable", "Public bootstrap is unavailable.")
			return
		}
		write(w, 201, map[string]any{"schemaVersion": "tracebolt.enrollment-invitation.v2", "snapshot": created.Snapshot(), "invitationSecret": created.Secret(), "bootstrap": bootstrap, "bootstrapSHA256": bootstrapSHA256, "serverNow": h.enrollment.Now()})
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) != 5 || parts[1] != "api" || parts[2] != "enrollment" || !enrollmentcrypto.ValidID(parts[3], "invite_") {
		fail(w, 404, "not_found", "Enrollment action is unavailable.")
		return
	}
	if parts[4] == "approve" {
		var input struct {
			RequestID              string `json:"requestId"`
			ExpectedRevision       uint64 `json:"expectedRevision"`
			ExpectedKeyFingerprint string `json:"expectedKeyFingerprint"`
		}
		if !readObject(w, r, 1024, []string{"requestId", "expectedRevision", "expectedKeyFingerprint"}, &input) {
			return
		}
		release, ok := beginOperatorMutation(w, r)
		if !ok {
			return
		}
		defer release()
		snapshot, e := h.enrollment.Approve(r.Context(), parts[3], input.RequestID, input.ExpectedKeyFingerprint, input.ExpectedRevision)
		release()
		if e != nil {
			enrollmentOperatorError(w, e)
			return
		}
		write(w, 200, snapshot)
		return
	}
	if parts[4] == "disable-renewal" {
		var input struct {
			RequestID        string `json:"requestId"`
			ExpectedRevision uint64 `json:"expectedRevision"`
		}
		if !readObject(w, r, 1024, []string{"requestId", "expectedRevision"}, &input) {
			return
		}
		release, ok := beginOperatorMutation(w, r)
		if !ok {
			return
		}
		defer release()
		result, e := h.enrollment.DisableRenewal(r.Context(), parts[3], input.RequestID, input.ExpectedRevision)
		if e != nil {
			enrollmentOperatorError(w, e)
			return
		}
		write(w, 200, result)
		return
	}
	if parts[4] == "terminate" {
		var input struct {
			RequestID        string                `json:"requestId"`
			ExpectedRevision uint64                `json:"expectedRevision"`
			Action           enrollmentstate.State `json:"action"`
		}
		if !readObject(w, r, 1024, []string{"requestId", "expectedRevision", "action"}, &input) {
			return
		}
		if input.Action != enrollmentstate.Canceled && input.Action != enrollmentstate.Rejected && input.Action != enrollmentstate.Revoked {
			fail(w, 400, "invalid_action", "Enrollment action is unsupported.")
			return
		}
		release, ok := beginOperatorMutation(w, r)
		if !ok {
			return
		}
		defer release()
		snapshot, e := h.enrollment.Terminate(r.Context(), parts[3], input.RequestID, input.ExpectedRevision, input.Action)
		release()
		if e != nil {
			enrollmentOperatorError(w, e)
			return
		}
		write(w, 200, snapshot)
		return
	}
	fail(w, 404, "not_found", "Enrollment action is unavailable.")
}

// enrollmentClient is selected only after the operator listener's actual TLS,
// exact Host, path/framing and no-CORS guards. It never uses a browser session.
func (h *operatorHandler) enrollmentClient(w http.ResponseWriter, r *http.Request) {
	h.handleEnrollmentClient(w, r, false)
}

// NewLocalPairingHandler must be served exclusively on the private manager
// Unix socket. No TCP path or request header can select local authority.
func NewLocalPairingHandler(service *enrollmentservice.Service, bootstrap EnrollmentBootstrap) (http.Handler, error) {
	if !service.LocalPairingAvailable() || bootstrap.Profile != "http-test" || bootstrap.CollectionProfile != service.Binding().CollectionProfile {
		return nil, enrollmentservice.ErrPlatform
	}
	h := &operatorHandler{enrollment: service, enrollmentBootstrap: bootstrap, insecureHTTPTest: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "tracebolt-local" || r.URL.RawQuery != "" {
			fail(w, 400, "invalid_peer", "Local pairing request rejected.")
			return
		}
		r.RemoteAddr = "127.0.0.1:0" // Dedicated local admission bucket.
		h.handleEnrollmentClient(w, r, true)
	}), nil
}

func (h *operatorHandler) handleEnrollmentClient(w http.ResponseWriter, r *http.Request, local bool) {
	if h.enrollment == nil {
		fail(w, 404, "enrollment_unavailable", "Enrollment is not configured.")
		return
	}
	if r.Method != "POST" {
		fail(w, 405, "method_not_allowed", "Method is unsupported.")
		return
	}
	for _, name := range []string{"Cookie", "Origin", "Authorization", "Proxy-Authorization", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Content-Encoding", "X-CSRF-Token"} {
		if len(r.Header.Values(name)) > 0 {
			fail(w, 400, "invalid_client_headers", "Native enrollment does not accept browser or forwarded credentials.")
			return
		}
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 0 {
		fail(w, 400, "invalid_client_framing", "A bounded JSON request is required.")
		return
	}
	if local && r.URL.Path == "/v2/enrollment/claim" {
		fail(w, 404, "not_found", "Invitation claims require the configured network route.")
		return
	}
	if r.URL.Path == "/v2/enrollment/self-claim" || r.URL.Path == "/v2/enrollment/self-bootstrap" {
		if !local && (!h.enrollment.SelfClaimAvailable() || h.insecureHTTPTest || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13) {
			fail(w, 404, "enrollment_unavailable", "TLS self-registration is not configured.")
			return
		}
		if r.URL.Path == "/v2/enrollment/self-bootstrap" {
			var input struct {
				InvitationID string `json:"invitationId"`
			}
			if !readObject(w, r, 1024, []string{"invitationId"}, &input) {
				return
			}
			if !enrollmentcrypto.ValidID(input.InvitationID, "invite_") {
				fail(w, 400, "invalid_enrollment_request", "Invitation identity is invalid.")
				return
			}
			if !local && !h.bootstrapAdmission.allow(r.RemoteAddr, h.enrollment.Now()) {
				fail(w, 429, "enrollment_busy", "Enrollment is temporarily busy.")
				return
			}
			bootstrap := h.enrollmentBootstrap
			bootstrap.InvitationID = input.InvitationID
			if local {
				bootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.local.v1"
			}
			write(w, 200, bootstrap)
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, "/v2/enrollment/renewal/") {
		if h.insecureHTTPTest || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13 || h.enrollment.Binding().Profile != "tls" {
			fail(w, 400, "renewal_tls_required", "Automatic renewal requires the fresh TLS identity profile.")
			return
		}
		h.enrollmentRenewal(w, r)
		return
	}
	if r.URL.Path == "/v2/enrollment/challenge" {
		var input struct {
			InvitationID string `json:"invitationId"`
			ClaimID      string `json:"claimId"`
			Purpose      string `json:"purpose"`
		}
		if !readObject(w, r, 1024, []string{"invitationId", "claimId", "purpose"}, &input) {
			return
		}
		peer, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			fail(w, 400, "invalid_peer", "Native peer is unavailable.")
			return
		}
		challenge, e := h.enrollment.Challenge(peer, input.InvitationID, input.ClaimID, input.Purpose)
		if e != nil {
			enrollmentError(w, e)
			return
		}
		write(w, 200, challenge)
		return
	}
	switch r.URL.Path {
	case "/v2/enrollment/claim", "/v2/enrollment/self-claim", "/v2/enrollment/status", "/v2/enrollment/credential", "/v2/enrollment/activate":
	default:
		fail(w, 404, "not_found", "Enrollment route is unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, enrollmentcrypto.MaxClaimBytes)
	raw, e := io.ReadAll(r.Body)
	if e != nil {
		fail(w, 413, "request_too_large", "Enrollment proof exceeds its size limit.")
		return
	}
	// This extraction does not authorize anything. The crypto verifier rejects
	// duplicate/unknown/null/non-string fields and checks exact context afterward.
	var envelope struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Challenge) != 43 {
		fail(w, 400, "invalid_proof", "Enrollment proof is invalid.")
		return
	}
	var result any
	switch r.URL.Path {
	case "/v2/enrollment/claim":
		result, e = h.enrollment.Claim(r.Context(), envelope.Challenge, raw)
	case "/v2/enrollment/self-claim":
		if local {
			result, e = h.enrollment.LocalClaim(r.Context(), envelope.Challenge, raw)
		} else {
			result, e = h.enrollment.SelfClaim(r.Context(), envelope.Challenge, raw)
		}
	case "/v2/enrollment/status":
		result, e = h.enrollment.Status(r.Context(), envelope.Challenge, raw)
	case "/v2/enrollment/credential":
		result, e = h.enrollment.CredentialEnvelope(r.Context(), envelope.Challenge, raw)
	case "/v2/enrollment/activate":
		result, e = h.enrollment.Activate(r.Context(), envelope.Challenge, raw)
	}
	if e != nil {
		enrollmentError(w, e)
		return
	}
	write(w, 200, result)
}
func enrollmentError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, enrollmentstate.ErrNotImplemented):
		fail(w, 400, "renewal_not_enabled", "Automatic renewal requires an explicitly enabled fresh TLS identity.")
	case errors.Is(e, enrollmentstate.ErrCapacity):
		fail(w, 409, "enrollment_capacity_reached", "Enrollment retention limit reached; existing identities are not automatically deleted or reset.")
	case errors.Is(e, enrollmentstore.ErrBusy):
		w.Header().Set("Retry-After", "15")
		fail(w, 429, "storage_busy", "Enrollment storage is temporarily busy.")
	case errors.Is(e, enrollmentservice.ErrBusy):
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "enrollment_busy", "Enrollment is temporarily busy.")
	case errors.Is(e, enrollmentservice.ErrChallenge), errors.Is(e, enrollmentcrypto.ErrProof), errors.Is(e, enrollmentstate.ErrProof), errors.Is(e, enrollmentstate.ErrExpired), errors.Is(e, enrollmentstate.ErrNotFound):
		fail(w, 401, "enrollment_proof_rejected", "Enrollment proof is invalid or expired.")
	case errors.Is(e, enrollmentstate.ErrConflict), errors.Is(e, enrollmentstate.ErrState):
		fail(w, 409, "enrollment_state_conflict", "Enrollment state changed; refresh before continuing.")
	case errors.Is(e, enrollmentcrypto.ErrContract), errors.Is(e, enrollmentstate.ErrInvalid), errors.Is(e, enrollmentservice.ErrPlatform):
		fail(w, 400, "invalid_enrollment_request", "Enrollment request is invalid or unsupported.")
	case errors.Is(e, enrollmentstore.ErrStorage), errors.Is(e, enrollmentissuer.ErrConfiguration), errors.Is(e, enrollmentissuer.ErrSigning):
		fail(w, 503, "enrollment_unavailable", "Enrollment is temporarily unavailable.")
	default:
		fail(w, 503, "enrollment_unavailable", "Enrollment is temporarily unavailable.")
	}
}

func validEnrollmentBootstrap(service *enrollmentservice.Service, b EnrollmentBootstrap, origin string, httpTest bool) bool {
	binding := service.Binding()
	profile := "tls"
	if httpTest {
		profile = "http-test"
	}
	version := "tracebolt.enrollment-bootstrap.v2"
	if service.AutomaticRenewal() {
		version = "tracebolt.enrollment-bootstrap.renewable.v1"
		if b.RenewalPolicy != enrollmentcrypto.RenewalPolicySameKey || b.AgentOrigin != service.RenewalAgentOrigin() || httpTest {
			return false
		}
	} else if b.RenewalPolicy != "" {
		return false
	}
	if b.SchemaVersion != version || b.ManagerInstanceID != binding.InstanceID || b.Profile != profile || b.Profile != binding.Profile || b.EnrollmentOrigin != origin || binding.Origin != origin || b.CollectionProfile != binding.CollectionProfile || b.InvitationID != "" {
		return false
	}
	u, e := url.Parse(b.AgentOrigin)
	scheme := "https"
	if httpTest {
		scheme = "http"
	}
	if e != nil || u.Scheme != scheme || u.Host == "" || b.AgentOrigin != scheme+"://"+u.Host || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(b.AgentOrigin, "\\%\r\n\t ") {
		return false
	}
	parse := func(raw string) ([]*x509.Certificate, bool) {
		if len(raw) == 0 || len(raw) > 16*1024 {
			return nil, false
		}
		var certs []*x509.Certificate
		rest := []byte(raw)
		for len(bytes.TrimSpace(rest)) > 0 {
			before := rest
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, false
			}
			consumed := before[:len(before)-len(rest)]
			canonical := pem.EncodeToMemory(block)
			if !bytes.Equal(bytes.Join(bytes.Fields(consumed), nil), bytes.Join(bytes.Fields(canonical), nil)) {
				return nil, false
			}
			cert, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return nil, false
			}
			certs = append(certs, cert)
			if len(certs) > 8 {
				return nil, false
			}
		}
		return certs, len(certs) > 0
	}
	issuer, ok := parse(b.IssuerPEM)
	if !ok || len(issuer) != 1 || !bytes.Equal(issuer[0].Raw, service.IssuerDER()) {
		return false
	}
	root, ok := parse(b.IssuerRootPEM)
	if !ok || len(root) != 1 || !bytes.Equal(root[0].Raw, service.RootDER()) || issuer[0].CheckSignatureFrom(root[0]) != nil {
		return false
	}
	if httpTest {
		return b.ServerCAPEM == ""
	}
	_, ok = parse(b.ServerCAPEM)
	return ok
}

// Operator lifecycle errors do not invalidate an otherwise active browser
// session. Only the shared operator authentication boundary emits its 401.
func enrollmentOperatorError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, enrollmentstate.ErrExpired), errors.Is(e, enrollmentstate.ErrState), errors.Is(e, enrollmentstate.ErrConflict):
		fail(w, 409, "enrollment_state_conflict", "Enrollment changed or expired; refresh before continuing.")
	case errors.Is(e, enrollmentstate.ErrNotFound):
		fail(w, 404, "enrollment_not_found", "Enrollment record is unavailable.")
	case errors.Is(e, enrollmentstate.ErrProof), errors.Is(e, enrollmentcrypto.ErrProof):
		fail(w, 400, "enrollment_confirmation_mismatch", "The selected key confirmation does not match.")
	default:
		enrollmentError(w, e)
	}
}

// The collection choice comes from the immutable instance binding; request
// fields can only acknowledge it, never select or widen an endpoint profile.
type invitationInput struct {
	RequestID                string `json:"requestId"`
	Platform                 string `json:"platform"`
	CollectionAcknowledged   bool   `json:"collectionAcknowledged"`
	InsecureHTTPAcknowledged bool   `json:"insecureHTTPAcknowledged"`
}

func readInvitationInput(w http.ResponseWriter, r *http.Request, profile string) (invitationInput, bool) {
	var input invitationInput
	fields := []string{"requestId", "platform"}
	switch profile {
	case enrollmentcrypto.CollectionProfile:
	case enrollmentcrypto.CollectionProfileWindowsInventory:
		fields = append(fields, "collectionAcknowledged", "insecureHTTPAcknowledged")
	case enrollmentcrypto.CollectionProfileOperational, enrollmentcrypto.CollectionProfilePackages, enrollmentcrypto.CollectionProfileComplete, enrollmentcrypto.CollectionProfileMacOSInventory:
		fields = append(fields, "collectionAcknowledged")
	default:
		fail(w, 503, "enrollment_unavailable", "Enrollment is not configured.")
		return input, false
	}
	if !readObject(w, r, 1024, fields, &input) {
		return input, false
	}
	if (enrollmentcrypto.ManagedCollectionProfile(profile) || profile == enrollmentcrypto.CollectionProfileWindowsInventory || profile == enrollmentcrypto.CollectionProfileMacOSInventory) && !input.CollectionAcknowledged {
		fail(w, 400, "collection_consent_required", "Explicit collection profile acknowledgement is required.")
		return input, false
	}
	return input, true
}

func (h *operatorHandler) enrollmentRenewal(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/enrollment/renewal/challenge" {
		var input struct {
			InvitationID    string `json:"invitationId"`
			ClaimID         string `json:"claimId"`
			CertificateHash string `json:"certificateHash"`
			Purpose         string `json:"purpose"`
		}
		if !readObject(w, r, 1024, []string{"invitationId", "claimId", "certificateHash", "purpose"}, &input) {
			return
		}
		peer, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			fail(w, 400, "invalid_peer", "Native peer is unavailable.")
			return
		}
		result, e := h.enrollment.RenewalChallenge(r.Context(), peer, input.InvitationID, input.ClaimID, input.CertificateHash, input.Purpose)
		if e != nil {
			enrollmentError(w, e)
			return
		}
		write(w, 200, result)
		return
	}
	switch r.URL.Path {
	case "/v2/enrollment/renewal/status", "/v2/enrollment/renewal/issue", "/v2/enrollment/renewal/activate":
	default:
		fail(w, 404, "not_found", "Renewal route is unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, enrollmentcrypto.MaxClaimBytes)
	raw, e := io.ReadAll(r.Body)
	if e != nil {
		fail(w, 413, "request_too_large", "Renewal proof exceeds its size limit.")
		return
	}
	var envelope struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Challenge) != 43 {
		fail(w, 400, "invalid_proof", "Renewal proof is invalid.")
		return
	}
	var result enrollmentservice.RenewalEnvelope
	switch r.URL.Path {
	case "/v2/enrollment/renewal/status":
		result, e = h.enrollment.RenewalStatus(r.Context(), envelope.Challenge, raw)
	case "/v2/enrollment/renewal/issue":
		result, e = h.enrollment.Renew(r.Context(), envelope.Challenge, raw)
	case "/v2/enrollment/renewal/activate":
		result, e = h.enrollment.ActivateRenewal(r.Context(), envelope.Challenge, raw)
	}
	if e != nil {
		enrollmentError(w, e)
		return
	}
	write(w, 200, result)
}

// The UI may only offer platforms that this configured store can enroll.
// macOS does not reuse Linux managed or Windows inventory authority.
func enrollmentPlatforms(binding enrollmentstate.Binding) []string {
	if binding.CollectionProfile == enrollmentcrypto.CollectionProfileMacOSInventory {
		if binding.Profile == "tls" {
			return []string{"darwin"}
		}
		return []string{}
	}
	if binding.CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory {
		return []string{"windows"}
	}
	return []string{"linux"}
}
