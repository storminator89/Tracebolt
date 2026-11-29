package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstate"
	"localrmm/internal/operatorauth"
	"localrmm/internal/windowsaccountupdates"
	"localrmm/internal/windowscontact"
)

const (
	windowsAccountUpdatesSubmitPath = "/api/windows-account-updates/submit"
	accountUpdatesTokenAge          = 10 * time.Minute
	accountUpdatesCaptureAge        = 2 * time.Minute
	accountUpdatesReportAge         = 24 * time.Hour
	accountUpdatesSlots             = 25
)

var (
	errAccountUpdatesToken    = errors.New("account updates token unavailable")
	errAccountUpdatesCapture  = errors.New("account updates capture time rejected")
	errAccountUpdatesCapacity = errors.New("account updates capacity reached")
)

// Use the existing manager-only original identity and current credential lease.
// A foreground reader never receives agent, enrollment or update action authority.
type windowsAccountUpdatesAuthority interface {
	Now() time.Time
	WindowsContactInputs(context.Context, time.Time) ([]windowscontact.Input, error)
	WithWindowsMonitoringAuthority(context.Context, []windowscontact.Input, func(func(time.Time) error) error) error
}

type accountUpdateToken struct {
	digest              [sha256.Size]byte
	identity            windowscontact.Input
	owner               operatorauth.Session
	issuedAt, expiresAt time.Time
}

type accountUpdateReport struct {
	identity  windowscontact.Input
	report    windowsaccountupdates.Report
	expiresAt time.Time
}

type accountUpdateSlot struct {
	pending *accountUpdateToken
	result  *accountUpdateReport
}

// Both requests and reports are memory-only. At most one of each for a bounded
// roster. Only a token digest is retained, and only until submission or expiry.
type windowsAccountUpdates struct {
	source windowsAccountUpdatesAuthority
	mu     sync.Mutex
	slots  map[string]accountUpdateSlot
	last   time.Time
}

func newWindowsAccountUpdates(source windowsAccountUpdatesAuthority) *windowsAccountUpdates {
	return &windowsAccountUpdates{source: source, slots: make(map[string]accountUpdateSlot)}
}

func windowsAccountUpdatesRoute(path string) (device, action string, ok bool) {
	parts := strings.Split(path, "/")
	if (len(parts) != 5 && len(parts) != 6) || parts[1] != "api" || parts[2] != "devices" || !enrollmentcrypto.ValidID(parts[3], "agent_") || parts[4] != "windows-account-updates" {
		return "", "", false
	}
	if len(parts) == 6 {
		if parts[5] != "request" {
			return "", "", false
		}
		action = parts[5]
	}
	return parts[3], action, true
}

func sameAccountUpdateIdentity(a, b windowscontact.Input) bool {
	return a.DeviceID == b.DeviceID && a.InvitationID == b.InvitationID && a.CertificateHash == b.CertificateHash
}

func (a *windowsAccountUpdates) prune(now time.Time) {
	for device, slot := range a.slots {
		if slot.pending != nil && (!now.Before(slot.pending.expiresAt) || slot.pending.owner.Lifetime().Err() != nil) {
			slot.pending = nil
		}
		if slot.result != nil && !now.Before(slot.result.expiresAt) {
			slot.result = nil
		}
		if slot.pending == nil && slot.result == nil {
			delete(a.slots, device)
		} else {
			a.slots[device] = slot
		}
	}
}

// Prepare changes while enrollment and operator authority are still held. Keep
// the broker lock through the lease's return so a failed source transaction can
// never publish a new token/report or consume a token. No network I/O happens
// while the broker or auth lease is held.
func (a *windowsAccountUpdates) admitted(ctx context.Context, device string, owner operatorauth.Session, prepare func(windowscontact.Input, time.Time) (func(), error)) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(owner.Lifetime(), cancel)
	defer stop()
	inputs, err := a.source.WindowsContactInputs(ctx, a.source.Now().UTC())
	if err != nil {
		return err
	}
	var binding windowscontact.Input
	for _, in := range inputs {
		if in.DeviceID == device {
			if binding.DeviceID != "" || !in.Authorized || in.InvitationID == "" || in.CertificateHash == "" {
				return enrollmentstate.ErrProof
			}
			binding = in
		}
	}
	if binding.DeviceID == "" {
		return enrollmentstate.ErrNotFound
	}
	var commit, releaseSession func()
	locked := false
	defer func() {
		if locked {
			a.mu.Unlock()
		}
		if releaseSession != nil {
			releaseSession()
		}
	}()
	err = a.source.WithWindowsMonitoringAuthority(ctx, []windowscontact.Input{binding}, func(guard func(time.Time) error) error {
		var e error
		releaseSession, e = owner.BeginMutation(ctx)
		if e != nil {
			return e
		}
		a.mu.Lock()
		locked = true
		now := a.source.Now().UTC()
		if now.Before(a.last) {
			clear(a.slots)
			return enrollmentstate.ErrProof
		}
		if !now.Before(owner.ExpiresAt) || owner.Lifetime().Err() != nil {
			return operatorauth.ErrUnauthenticated
		}
		if e = guard(now); e != nil {
			return e
		}
		a.last = now
		a.prune(now)
		commit, e = prepare(binding, now)
		if e != nil {
			return e
		}
		return guard(now)
	})
	if err == nil {
		if owner.Lifetime().Err() != nil || !a.source.Now().Before(owner.ExpiresAt) {
			return operatorauth.ErrUnauthenticated
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if commit != nil {
			commit()
		}
	}
	return err
}

func (h *operatorHandler) windowsAccountUpdatesAPI(w http.ResponseWriter, r *http.Request, device, action string) {
	a := h.windowsAccountUpdates
	if a == nil {
		fail(w, 404, "account_updates_unavailable", "Account update reports are not enabled.")
		return
	}
	owner, ok := operatorContext(r)
	if !ok || !operatorStillActive(w, r) {
		if !ok {
			fail(w, 401, "authentication_required", "Sign in to continue.")
		}
		return
	}
	if action == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			fail(w, 405, "method_not_allowed", "Use GET for the account update report.")
			return
		}
		response := struct {
			Report    *windowsaccountupdates.Report `json:"report"`
			ExpiresAt *time.Time                    `json:"expiresAt"`
		}{}
		err := a.admitted(r.Context(), device, owner.session, func(binding windowscontact.Input, _ time.Time) (func(), error) {
			if report := a.slots[device].result; report != nil && sameAccountUpdateIdentity(report.identity, binding) {
				response.Report, response.ExpiresAt = &report.report, &report.expiresAt
			}
			return nil, nil
		})
		if err != nil {
			accountUpdatesError(w, err)
			return
		}
		if operatorStillActive(w, r) {
			write(w, http.StatusOK, response)
		}
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, 405, "method_not_allowed", "Use POST to request a foreground report.")
		return
	}
	if owner.session.Named() {
		fail(w, 403, "operator_capability_required", "An administrator must request the foreground report.")
		return
	}
	if !h.app.authorizeJSONMutation(w, r) || !readObject(w, r, 128, nil, &struct{}{}) {
		return
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		accountUpdatesError(w, err)
		return
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256(secret[:])
	clear(secret[:])
	var expiresAt time.Time
	err := a.admitted(r.Context(), device, owner.session, func(binding windowscontact.Input, now time.Time) (func(), error) {
		slot, existing := a.slots[device]
		if !existing && len(a.slots) >= accountUpdatesSlots {
			return nil, errAccountUpdatesCapacity
		}
		expiresAt = now.Add(accountUpdatesTokenAge)
		if owner.session.ExpiresAt.Before(expiresAt) {
			expiresAt = owner.session.ExpiresAt
		}
		gate := owner.session
		gate.Token, gate.CSRFToken = "", ""
		slot.pending = &accountUpdateToken{digest: digest, identity: binding, owner: gate, issuedAt: now, expiresAt: expiresAt}
		return func() { a.slots[device] = slot }, nil
	})
	if err != nil {
		accountUpdatesError(w, err)
		return
	}
	if operatorStillActive(w, r) {
		write(w, http.StatusCreated, struct {
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expiresAt"`
			Origin    string    `json:"origin"`
			DeviceID  string    `json:"deviceId"`
		}{token, expiresAt, h.origin, device})
	}
}

func accountUpdatesBearer(r *http.Request) ([sha256.Size]byte, bool) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return [sha256.Size]byte{}, false
	}
	token, ok := strings.CutPrefix(headers[0], "Bearer ")
	if !ok || len(token) != 43 {
		return [sha256.Size]byte{}, false
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(secret) != 32 {
		return [sha256.Size]byte{}, false
	}
	digest := sha256.Sum256(secret)
	clear(secret)
	return digest, true
}

func (a *windowsAccountUpdates) findToken(digest [sha256.Size]byte) *accountUpdateToken {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.source.Now().UTC()
	if now.Before(a.last) {
		clear(a.slots)
		return nil
	}
	a.last = now
	a.prune(now)
	for _, slot := range a.slots {
		if slot.pending != nil && slot.pending.digest == digest {
			return slot.pending
		}
	}
	return nil
}

func (h *operatorHandler) submitWindowsAccountUpdates(w http.ResponseWriter, r *http.Request) {
	a := h.windowsAccountUpdates
	if a == nil || h.insecureHTTPTest || r.TLS == nil {
		fail(w, 404, "account_updates_unavailable", "Account update reports are not enabled.")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, 405, "method_not_allowed", "Use POST to submit a foreground report.")
		return
	}
	for _, header := range []string{"Origin", "Cookie", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
		if len(r.Header.Values(header)) != 0 {
			fail(w, 403, "native_reader_required", "This route requires the foreground reader with bearer authorization.")
			return
		}
	}
	digest, ok := accountUpdatesBearer(r)
	if !ok {
		accountUpdatesError(w, errAccountUpdatesToken)
		return
	}
	intent := a.findToken(digest)
	if intent == nil {
		accountUpdatesError(w, errAccountUpdatesToken)
		return
	}
	if types := r.Header.Values("Content-Type"); len(types) != 1 || types[0] != "application/json" {
		fail(w, 415, "json_required", "Content-Type must be application/json.")
		return
	}
	if r.ContentLength > windowsaccountupdates.MaxReportBytes {
		fail(w, 413, "body_too_large", "Report exceeds the byte limit.")
		return
	}
	if r.ContentLength <= 0 {
		fail(w, 400, "invalid_framing", "A non-empty, bounded report body is required.")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, windowsaccountupdates.MaxReportBytes))
	if err != nil {
		var maximum *http.MaxBytesError
		if errors.As(err, &maximum) {
			fail(w, 413, "body_too_large", "Report exceeds the byte limit.")
		} else {
			fail(w, 400, "invalid_report", "The report could not be read.")
		}
		return
	}
	report, err := windowsaccountupdates.DecodeReport(raw)
	clear(raw)
	if err != nil || report.Validate() != nil {
		fail(w, 400, "invalid_report", "The report does not match the bounded account update format.")
		return
	}
	device := intent.identity.DeviceID
	err = a.admitted(r.Context(), device, intent.owner, func(binding windowscontact.Input, now time.Time) (func(), error) {
		slot := a.slots[device]
		if slot.pending != intent || !now.Before(intent.expiresAt) || !sameAccountUpdateIdentity(intent.identity, binding) {
			return nil, errAccountUpdatesToken
		}
		if report.CollectedAt.Before(intent.issuedAt) || report.CollectedAt.After(now) || now.Sub(report.CollectedAt) > accountUpdatesCaptureAge {
			return nil, errAccountUpdatesCapture
		}
		if slot.result != nil && sameAccountUpdateIdentity(slot.result.identity, binding) && !report.CollectedAt.After(slot.result.report.CollectedAt) {
			return nil, errAccountUpdatesCapture
		}
		slot.pending = nil
		slot.result = &accountUpdateReport{identity: binding, report: report, expiresAt: report.CollectedAt.Add(accountUpdatesReportAge)}
		return func() { a.slots[device] = slot }, nil
	})
	if err != nil {
		accountUpdatesError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func accountUpdatesError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errAccountUpdatesToken), errors.Is(err, operatorauth.ErrUnauthenticated):
		fail(w, 401, "account_updates_not_authorized", "The report request or operator session is no longer authorized.")
	case errors.Is(err, enrollmentstate.ErrProof), errors.Is(err, enrollmentstate.ErrState), errors.Is(err, enrollmentstate.ErrExpired), errors.Is(err, enrollmentstate.ErrNotFound):
		fail(w, 404, "account_updates_device_unavailable", "An authorized Windows device is required.")
	case errors.Is(err, errAccountUpdatesCapture):
		fail(w, 400, "account_updates_capture_time", "The capture is outside the allowed report window.")
	case errors.Is(err, errAccountUpdatesCapacity):
		fail(w, 429, "account_updates_capacity", "The foreground report capacity is full.")
	default:
		fail(w, 503, "account_updates_unavailable", "Account update reports are temporarily unavailable.")
	}
}
