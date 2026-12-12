package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"localrmm/internal/enrollmentclient"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/lanclient"
	"localrmm/internal/windowspackage"
	"localrmm/internal/windowsservice"
	"localrmm/internal/windowssetup"
	"localrmm/internal/windowssetupui"
)

type setupWizardOutcomeError struct {
	beforeMutation bool
	cause          error
}

func (*setupWizardOutcomeError) Error() string {
	return "Setup did not complete; inspect the reported phase"
}
func (e *setupWizardOutcomeError) Unwrap() error { return e.cause }

var errSetupRemovalPending = errors.New("service removal remains pending; files and private state are retained")

// The legacy and WinUI presenters review the same public disclosures and
// package identity. Building this value never registers a native hook.
func setupWizardUIConfig(manifest windowspackage.Manifest, publicBootstrap []byte) windowssetupui.Config {
	return windowssetupui.Config{
		Version: manifest.Version, SourceCommit: manifest.SourceCommit,
		PayloadSHA256: manifest.SHA256, Architecture: manifest.Architecture,
		InitialPublicBootstrap: publicBootstrap,
		Disclosure:             setupWizardDisclosure(), HTTPDisclosure: setupWizardHTTPDisclosure(),
		ReadAdminDisclosure: setupWizardReadAdminDisclosure(false), ReadAdminHTTPDisclosure: setupWizardReadAdminDisclosure(true),
		ReadAdminSummary: setupWizardReadAdminSummary(), ReadAdminHTTPSummary: setupWizardReadAdminHTTPRiskSummary,
		AutomaticRenewalDisclosure: enrollmentclient.AutomaticRenewalPrivacy,
	}
}

func setupWizardConsent() lanclient.WindowsCapabilityConsent {
	return lanclient.WindowsCapabilityConsent{SchemaVersion: lanclient.WindowsCapabilityConsentVersionV3, CollectionProfile: enrollmentcrypto.CollectionProfileWindowsInventory, Scopes: readSetupScopes(), Acknowledged: true}
}
func setupWizardHTTPDisclosure() string {
	var out bytes.Buffer
	consent := setupWizardConsent()
	consent.InsecureHTTPAcknowledged = true
	_ = writeReadSetupDisclosure(&out, consent)
	return out.String()
}

func setupWizardDisclosure() string {
	var out bytes.Buffer
	_ = writeReadSetupDisclosure(&out, setupWizardConsent())
	out.WriteString("\nThis is an unsigned, unreleased fresh-host Setup preview. It supports exactly the five disclosed read scopes. HTTPS is the default; a matching disposable HTTP-test bootstrap requires a separate plaintext-risk acknowledgement. Setup creates app-only protected directories and one limited LocalService service. No upgrade, repair, transport fallback, startup-metadata scope or automatic manager approval is included.\n\nAfter you choose Install, an interrupted or rejected enrollment may leave a disabled service and protected identity/state. Setup cannot reset or retry that installation. Keep all state for administrator review. Cancel before Install makes no installation changes. The dedicated hidden-input console displays public trust and accepts the invitation without echo. Keep it open until Setup finishes.\n\nUninstall removes only the receipt-owned service; executable, public bootstrap, identity, counters and grants remain. Manager trust is not revoked. Reinstallation remains blocked by retained state.")
	return out.String()
}
func setupWizardBootstrap(raw []byte) (enrollmentclient.Bootstrap, error) {
	b, err := enrollmentclient.ParseBootstrap(raw)
	if err != nil || validateWindowsBootstrapConsent(b, enrollmentcrypto.CollectionProfileWindowsInventory, b.Profile == "http-test") != nil {
		return enrollmentclient.Bootstrap{}, enrollmentclient.ErrBootstrap
	}
	return b, nil
}
func setupWizardAcknowledgedBootstrap(raw []byte, insecureAcknowledged bool, renewal ...bool) (enrollmentclient.Bootstrap, lanclient.WindowsCapabilityConsent, error) {
	b, err := setupWizardBootstrap(raw)
	if err != nil || validateWindowsBootstrapConsent(b, enrollmentcrypto.CollectionProfileWindowsInventory, insecureAcknowledged) != nil || validateWindowsRenewalConsent(b, renewal...) != nil {
		return enrollmentclient.Bootstrap{}, lanclient.WindowsCapabilityConsent{}, enrollmentclient.ErrBootstrap
	}
	consent := setupWizardConsent()
	consent.InsecureHTTPAcknowledged = insecureAcknowledged
	return b, consent, nil
}

func setupWizardPreview(raw []byte) (windowssetupui.TrustPreview, error) {
	b, err := setupWizardBootstrap(raw)
	if err != nil {
		return windowssetupui.TrustPreview{}, err
	}
	p := windowssetupui.TrustPreview{AutomaticPairing: b.SchemaVersion == enrollmentclient.AutomaticBootstrapVersion, AutomaticRenewal: b.RenewalPolicy != "", ManagerID: b.ManagerInstanceID, EnrollmentOrigin: b.EnrollmentOrigin, AgentOrigin: b.AgentOrigin, HTTPTest: b.Profile == "http-test"}
	for _, field := range []struct{ label, value string }{{"Server CA", b.ServerCAPEM}, {"Issuer root", b.IssuerRootPEM}, {"Issuer", b.IssuerPEM}} {
		rest := []byte(field.value)
		for len(bytes.TrimSpace(rest)) > 0 {
			block, next := pem.Decode(rest)
			if block == nil {
				return windowssetupui.TrustPreview{}, enrollmentclient.ErrBootstrap
			}
			sum := sha256.Sum256(block.Bytes)
			p.Fingerprints = append(p.Fingerprints, hex.EncodeToString(sum[:]))
			rest = next
		}
	}
	return p, nil
}

// An automatic setup has no invitation prompt. Its full public disclosures
// and trust values are already available on the mandatory review page. Bind
// the in-window display to the exact reviewed configuration again at enrollment.
type setupPairing struct {
	expected enrollmentclient.Bootstrap
	show     func(string)
}

func setupPresentation(b enrollmentclient.Bootstrap, progress func(string), open func() (io.Writer, func() error, error)) (*setupPairing, io.Writer, func() error, error) {
	if b.SchemaVersion != enrollmentclient.AutomaticBootstrapVersion {
		w, close, err := open()
		return nil, w, close, err
	}
	if b.Profile != "tls" || b.RenewalPolicy != "" || progress == nil {
		return nil, nil, nil, errLifecycle
	}
	return &setupPairing{expected: b, show: progress}, io.Discard, func() error { return nil }, nil
}

func (p *setupPairing) display(d enrollmentclient.TrustDisplay) error {
	if d.HTTPTest || d.Profile != p.expected.Profile || d.ManagerInstanceID != p.expected.ManagerInstanceID || d.InvitationID != p.expected.InvitationID || d.EnrollmentOrigin != p.expected.EnrollmentOrigin || d.AgentOrigin != p.expected.AgentOrigin || d.CollectionProfile != p.expected.CollectionProfile {
		return errLifecycle
	}
	line, err := windowssetupui.PairingProgress(d.KeyFingerprint, d.ComparisonCode)
	if err != nil {
		return err
	}
	p.show(line)
	return nil
}

type setupWizardInstallSteps struct {
	validate      func([]byte) error
	compatibility func(context.Context, []byte) error
	preflight     func(context.Context) error
	console       func() (func() error, error)
	provision     func(context.Context, []byte) (string, func() error, error)
	install       func(context.Context, string) error
}

// A progress callback may overlap a Cancel or run past the operation deadline.
// Check both sides before starting the advertised step.
func beginSetupStep(ctx context.Context, progress func(string), message string) error {
	if err := lifecycleContextError(ctx); err != nil {
		return err
	}
	progress(message)
	return lifecycleContextError(ctx)
}

// All untrusted public input and manager compatibility are checked before
// console allocation or the first disk/service/key/grant write. There is no
// automatic rollback, mutation retry or post-failure re-enrollment.
func setupWizardInstall(ctx context.Context, raw []byte, s setupWizardInstallSteps, progress func(string)) (err error) {
	mutationAttempted := false
	defer func() {
		if err != nil {
			err = &setupWizardOutcomeError{!mutationAttempted, err}
		}
	}()
	if ctx == nil || s.validate == nil || s.compatibility == nil || s.preflight == nil || s.console == nil || s.provision == nil || s.install == nil || progress == nil {
		return errLifecycle
	}
	if err = lifecycleContextError(ctx); err != nil {
		return err
	}
	if err = s.validate(raw); err != nil {
		return err
	}
	if err = beginSetupStep(ctx, progress, "Checking Setup and looking for an existing installation."); err != nil {
		return err
	}
	if err = s.preflight(ctx); err != nil {
		return err
	}
	if err = beginSetupStep(ctx, progress, "Checking that your manager supports this version of Setup."); err != nil {
		return err
	}
	err = s.compatibility(ctx, raw)
	// The transport intentionally maps request failures to public reasons;
	// a locally canceled request is not evidence of manager incompatibility.
	if e := lifecycleContextError(ctx); e != nil {
		return e
	}
	if err != nil {
		return windowssetup.PublicManagerFailure(err)
	}
	closeConsole, err := s.console()
	if err != nil || closeConsole == nil {
		return errLifecycle
	}
	defer func() {
		if e := closeConsole(); err == nil && e != nil {
			err = e
		}
	}()
	if err = beginSetupStep(ctx, progress, "Creating fresh protected application files. Cancellation after this point retains partial state and cannot be retried automatically."); err != nil {
		return err
	}
	mutationAttempted = true
	path, closePackage, err := s.provision(ctx, raw)
	if closePackage != nil {
		defer func() {
			if e := closePackage(); err == nil && e != nil {
				err = e
			}
		}()
	}
	if err != nil {
		return err
	}
	if path == "" || closePackage == nil {
		return errLifecycle
	}
	if err = lifecycleContextError(ctx); err != nil {
		return err
	}
	if err = s.install(ctx, path); err != nil {
		return err
	}
	// The UI announces Start only from the final result, after deferred cleanup.
	return nil
}

type setupWizardRemovalSteps struct {
	receipt        func() (windowsservice.Receipt, error)
	inspectOwned   func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error)
	inspectRemoval func(context.Context, windowsservice.Receipt) (windowsservice.Snapshot, error)
	stop           func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error)
	remove         func(context.Context, windowsservice.Receipt) (windowsservice.ApplyResult, error)
	pending        func(error) bool
	wait           func(context.Context) error
}

const setupRemovalCompletedText = "Service removal confirmed. Executable, public bootstrap and all private state remain; manager trust was not revoked. Reinstallation remains blocked."

// The native GUI shares the CLI installer lease, including stop/deletion polling
// and release. Do not display its completion message until the lease is checked
// and closed successfully; an error still retains all private state.
func setupWizardUninstallWithLease(ctx context.Context, open receiptOpener, s setupWizardRemovalSteps, progress func(string)) error {
	if progress == nil {
		return errLifecycle
	}
	complete := false
	_, err := withReceiptLease(ctx, open, func(retained installReceipt, _ receiptStore) (any, error) {
		s.receipt = func() (windowsservice.Receipt, error) { return retained.Service, nil }
		return nil, setupWizardUninstall(ctx, s, func(text string) {
			if text == setupRemovalCompletedText {
				complete = true
				return
			}
			progress(text)
		})
	})
	if err == nil && complete {
		progress(setupRemovalCompletedText)
	}
	if err != nil {
		// Acquisition or final lease failure occurs outside the removal body.
		// Keep the existing finite receipt-stage diagnostic when no earlier
		// removal phase is present, without hiding any combined primary cause.
		found := false
		if chain, valid := setupErrorChain(err); valid {
			for _, current := range chain {
				if e, ok := current.(*removalFailure); ok && e != nil {
					found = true
					break
				}
			}
		}
		if !found {
			err = &removalFailure{step: "receipt", original: err, detail: err}
		}
	}
	return err
}

func setupWizardUninstall(ctx context.Context, s setupWizardRemovalSteps, progress func(string)) (err error) {
	step := "validate"
	var detail error
	defer func() {
		if err != nil {
			if detail == nil {
				detail = err
			}
			err = &removalFailure{step: step, original: err, detail: detail}
		}
	}()
	if ctx == nil || s.receipt == nil || s.inspectOwned == nil || s.inspectRemoval == nil || s.stop == nil || s.remove == nil || s.pending == nil || s.wait == nil || progress == nil {
		return errLifecycle
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	step = "context"
	if err = lifecycleContextError(ctx); err != nil {
		return err
	}
	step = "receipt"
	r, err := s.receipt()
	if err != nil {
		return err
	}
	step = "owned"
	if err = lifecycleContextError(ctx); err != nil {
		return err
	}
	snap, err := s.inspectOwned(ctx, r)
	if err != nil {
		return err
	}
	step = "state"
	sawStopPending := snap.State == windowsservice.StopPending
	if snap.State != windowsservice.Running && snap.State != windowsservice.Stopped && !sawStopPending {
		return errSetupRemovalPending
	}
	if snap.State == windowsservice.Running {
		step = "stop"
		if err = beginSetupStep(ctx, progress, "Stopping the exact receipt-owned service once. Files, identity and grants will remain."); err != nil {
			return err
		}
		if _, err = s.stop(ctx, r); err != nil {
			return err
		}
	} else if sawStopPending {
		if err = beginSetupStep(ctx, progress, "Waiting for the service to finish stopping."); err != nil {
			return err
		}
	}
	if snap.State != windowsservice.Stopped {
		for {
			step = "stop-observe"
			if err = lifecycleContextError(ctx); err != nil {
				return err
			}
			snap, err = s.inspectOwned(ctx, r)
			if err != nil {
				return err
			}
			if snap.State == windowsservice.Stopped {
				break
			}
			step = "stop-state"
			// SCM may still report Running just after a new stop request. Once
			// StopPending is observed, a return to Running is not that stop.
			if snap.State == windowsservice.StopPending {
				sawStopPending = true
			} else if snap.State != windowsservice.Running || sawStopPending {
				return errSetupRemovalPending
			}
			step = "stop-wait"
			if detail = s.wait(ctx); detail != nil {
				return errSetupRemovalPending
			}
		}
	}
	step = "pre-delete"
	if err = beginSetupStep(ctx, progress, "Requesting removal of the owned, stopped service. Waiting for SCM to confirm absence."); err != nil {
		return err
	}
	step = "delete"
	result, err := s.remove(ctx, r)
	if err != nil {
		return err
	}
	step = "delete-result"
	if !result.Requested || !result.DeletePending || !result.StateRetained {
		return errSetupRemovalPending
	}
	// Cancellation cannot recall a deletion request. Keep the pending result
	// until an uninterrupted observation confirms absence.
	step = "absence-inspect"
	if detail = beginSetupStep(ctx, progress, "Service deletion is pending. Waiting for SCM to confirm absence."); detail != nil {
		return errSetupRemovalPending
	}
	for {
		step = "absence-inspect"
		if detail = lifecycleContextError(ctx); detail != nil {
			return errSetupRemovalPending
		}
		snap, err = s.inspectRemoval(ctx, r)
		if err != nil {
			detail = err
			if s.pending(err) {
				step = "absence-wait"
				detail = s.wait(ctx)
				if detail == nil {
					continue
				}
			}
			return errSetupRemovalPending
		}
		if detail = lifecycleContextError(ctx); detail != nil {
			return errSetupRemovalPending
		}
		if !snap.Exists {
			break
		}
		step = "absence-owned"
		// The removal-only observation already binds the SCM configuration to
		// this receipt without requiring a deleted account-name SID mapping.
		// A still-present object must remain stopped; it never proves absence.
		if snap.State != windowsservice.Stopped {
			return errSetupRemovalPending
		}
		step = "absence-wait"
		if detail = s.wait(ctx); detail != nil {
			return errSetupRemovalPending
		}
	}
	progress(setupRemovalCompletedText)
	return nil
}
