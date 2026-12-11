// Package windowssetupui is a native, fresh-install-only Windows setup wizard.
// It owns presentation and an inert consent state machine, never enrollment,
// service configuration, trust storage, or network access. Those operations belong
// to the caller's narrowly scoped hooks, invoked only after local confirmation.
package windowssetupui

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"unicode"
)

const maxBootstrapBytes = 64 * 1024

var (
	ErrUnsupported   = errors.New("Windows setup UI is unavailable on this platform")
	ErrConfiguration = errors.New("Windows setup UI configuration is incomplete or invalid")
	ErrOperation     = errors.New("setup did not complete; retained state requires inspection")
	ErrUI            = errors.New("Windows setup UI is unavailable")
)

// Config contains public provenance and the caller's complete privacy disclosure.
// Read admin uses a concise summary, with complete scope details available in the
// same scrollable review control. Profile presentation never grants consent.
// HTTPDisclosure must additionally contain every full plaintext-risk notice
// when a validated public bootstrap explicitly selects isolated HTTP-test.
type Config struct {
	Version, SourceCommit, PayloadSHA256, Architecture, Disclosure string
	// InitialPublicBootstrap is optional public-only enrollment configuration.
	// It is previewed exactly like a selected file and grants no consent.
	InitialPublicBootstrap                       []byte
	HTTPDisclosure                               string
	AutomaticRenewalDisclosure                   string
	ReadAdminDisclosure, ReadAdminHTTPDisclosure string
	ReadAdminSummary, ReadAdminHTTPSummary       string
	concise                                      bool
}

// TrustPreview contains only validated public bootstrap identity and trust.
// Fingerprints must be full, unlabelled, lowercase SHA-256 hexadecimal digests.
// HTTPTest is never inferred from a failed TLS operation or a user text field.
type TrustPreview struct {
	ManagerID, EnrollmentOrigin, AgentOrigin string
	Fingerprints                             []string
	HTTPTest                                 bool
	AutomaticRenewal, AutomaticPairing       bool
}

// Hooks is the boundary to the existing installation coordinator. Preview must
// be read-only and reject unknown/secret bootstrap fields. Install must retain
// existing state on every exit, never adopt an existing installation, and read
// the invitation only with the existing hidden local console implementation.
// Uninstall must retain installed files, identity and state, and cannot revoke
// the manager identity. Both mutating hooks must observe cancellation and return
// only after releasing console ownership. Progress accepts fixed public statuses,
// finite diagnostics and PairingProgress for tokenless HTTPS. No raw hook errors
// or unvalidated input may enter the presentation channel.
// Install's bool is true only for an explicitly reviewed HTTP-test bootstrap
// whose separate local plaintext-risk checkbox was checked. It is always false
// for TLS. Hooks must verify the same immutable bootstrap transport themselves.
type Hooks struct {
	Preview          func(publicBootstrap []byte) (TrustPreview, error)
	Install          func(context.Context, []byte, bool, func(string)) error
	InstallReadAdmin func(context.Context, []byte, bool, func(string)) error
	// Renewable hooks accept only the separate fresh same-key renewal acknowledgement.
	InstallRenewable          func(context.Context, []byte, bool, func(string)) error
	InstallReadAdminRenewable func(context.Context, []byte, bool, func(string)) error
	Uninstall                 func(context.Context, func(string)) error
}

type page uint8

const (
	pageInput page = iota
	pageReview
	pageOperation
)

type operation uint8

const (
	opNone operation = iota
	opInstall
	opUninstall
)

// flow is exclusively owned by the UI thread. No hook is called by a transition;
// this makes consent, double-submit, Back and interrupted flows testable without
// touching any Windows API or installation state.
type flow struct {
	page                                       page
	bootstrap                                  []byte
	trust                                      TrustPreview
	scope, service, identity, compared         bool
	httpAcknowledged                           bool
	renewalAcknowledged                        bool
	readAdmin                                  bool
	details                                    bool
	operation                                  operation
	busy, attempted, cancelRequested, finished bool
	sessionEndDeferred                         bool
	choosing                                   bool
	result                                     error
}

func (f *flow) clearConsent() {
	f.scope, f.service, f.identity, f.compared = false, false, false, false
	f.httpAcknowledged = false
	f.renewalAcknowledged = false
	f.details = false
}

// beginChoosing leaves the verified selection intact while the native dialog
// runs its own message loop. Only an actual file choice replaces it.
func (f *flow) beginChoosing() bool {
	if f.choosing || f.busy || f.attempted || f.page != pageInput {
		return false
	}
	f.choosing = true
	return true
}

func (f *flow) finishChoosing(chosen bool) bool {
	if !f.choosing {
		return false
	}
	f.choosing = false
	return chosen && f.clearSelection()
}

func (f *flow) clearSelection() bool {
	if f.busy || f.attempted || f.page != pageInput {
		return false
	}
	f.bootstrap, f.trust = nil, TrustPreview{}
	f.clearConsent()
	return true
}

func (f *flow) selectBootstrap(data []byte, trust TrustPreview) error {
	if !f.clearSelection() {
		return ErrConfiguration
	}
	if len(data) == 0 || len(data) > maxBootstrapBytes || !validTrust(trust) {
		return ErrConfiguration
	}
	f.bootstrap = append([]byte(nil), data...)
	trust.Fingerprints = append([]string(nil), trust.Fingerprints...)
	f.trust = trust
	return nil
}

func (f *flow) next() bool {
	if f.choosing || f.page != pageInput || f.busy || f.attempted || len(f.bootstrap) == 0 {
		return false
	}
	f.clearConsent()
	f.page = pageReview
	return true
}

func (f *flow) back() bool {
	if f.page != pageReview || f.busy || f.attempted {
		return false
	}
	f.clearConsent()
	f.page = pageInput
	return true
}

func (f *flow) canInstall() bool {
	return f.page == pageReview && !f.busy && !f.attempted && len(f.bootstrap) != 0 &&
		f.scope && f.service && f.identity && f.compared && (!f.trust.HTTPTest || f.httpAcknowledged) && f.renewalAcknowledged == f.trust.AutomaticRenewal
}

func (f *flow) httpApproved() bool {
	return f.canInstall() && f.trust.HTTPTest && f.httpAcknowledged
}

func previewAllowed(c Config, t TrustPreview) bool {
	return validTrust(t) && (!t.HTTPTest || validDisclosure(c.HTTPDisclosure)) && (!t.AutomaticRenewal || validDisclosure(c.AutomaticRenewalDisclosure))
}

// selectInitialBootstrap applies the same public preview and review boundary as
// manual selection. A present but invalid embedded bootstrap fails closed.
func selectInitialBootstrap(f *flow, c Config, h Hooks) error {
	if c.InitialPublicBootstrap == nil {
		return nil
	}
	if len(c.InitialPublicBootstrap) == 0 || len(c.InitialPublicBootstrap) > maxBootstrapBytes || h.Preview == nil {
		return ErrConfiguration
	}
	data := append([]byte(nil), c.InitialPublicBootstrap...)
	preview, err := h.Preview(append([]byte(nil), data...))
	if err != nil || !previewAllowed(c, preview) {
		return ErrConfiguration
	}
	return f.selectBootstrap(data, preview)
}

func (f *flow) begin(kind operation, uninstallConfirmed bool) bool {
	if f.choosing || f.busy || f.attempted {
		return false
	}
	switch kind {
	case opInstall:
		if !f.canInstall() {
			return false
		}
	case opUninstall:
		if f.page != pageInput || !uninstallConfirmed {
			return false
		}
	default:
		return false
	}
	f.operation, f.page, f.busy, f.attempted = kind, pageOperation, true, true
	f.clearConsent()
	return true
}

// requestClose permits immediate close before apply or after the hook returned.
// While any hook owns the operation, Close instead asks it to cancel and leaves
// the window/message pump alive. Calling this repeatedly cannot start work.
func (f *flow) requestClose() bool {
	if !f.busy {
		return true
	}
	f.cancelRequested = true
	return false
}

// A query is not a notification that Windows actually ended the session.
func (f *flow) allowSessionEnd() bool {
	if f.requestClose() {
		return true
	}
	f.sessionEndDeferred = true
	return false
}

func (f *flow) stoppingNote() string {
	if f.sessionEndDeferred {
		return "Windows asked Setup to close. Waiting for the active operation to finish."
	}
	return "Stopping Setup. Files, identity and state already created will be kept."
}

func (f *flow) finishedNote() string {
	if f.sessionEndDeferred {
		return "If you still want to sign out, restart or shut down, close Setup and ask Windows again."
	}
	return "You can close Setup. It will not retry or undo changes."
}

func (f *flow) complete(err error) bool {
	if !f.busy {
		return false
	}
	f.busy, f.finished = false, true
	if err != nil {
		f.result = ErrOperation
	}
	return true
}

func validConfig(c Config, h Hooks) bool {
	return publicLine(c.Version, 128) && publicLine(c.SourceCommit, 128) &&
		validDigest(c.PayloadSHA256) && (c.Architecture == "amd64" || c.Architecture == "arm64") &&
		validDisclosure(c.Disclosure) && (c.HTTPDisclosure == "" || validDisclosure(c.HTTPDisclosure)) &&
		h.Preview != nil && h.Install != nil && h.Uninstall != nil &&
		((c.ReadAdminDisclosure == "" && c.ReadAdminHTTPDisclosure == "" && c.ReadAdminSummary == "" && c.ReadAdminHTTPSummary == "" && h.InstallReadAdmin == nil) || readAdminAvailable(c, h))
}

func validDisclosure(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 64*1024 && !strings.ContainsRune(s, 0)
}

func publicLine(s string, limit int) bool {
	if strings.TrimSpace(s) == "" || len(s) > limit {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validDigest(s string) bool { return validLowerHex(s, 64) }

func validLowerHex(s string, size int) bool {
	if len(s) != size || s != strings.ToLower(s) {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b)*2 == size
}

func validOrigin(s string, httpTest bool) bool {
	if !publicLine(s, 2048) {
		return false
	}
	u, err := url.Parse(s)
	scheme := "https"
	if httpTest {
		scheme = "http"
	}
	return err == nil && u.Scheme == scheme && u.Host != "" && u.Hostname() != "" &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		u.Opaque == "" && (u.Path == "" || u.Path == "/") && u.RawPath == ""
}

func validTrust(t TrustPreview) bool {
	if t.AutomaticRenewal && t.HTTPTest || t.AutomaticPairing && (t.HTTPTest || t.AutomaticRenewal) {
		return false
	}
	if !publicLine(t.ManagerID, 256) || !validOrigin(t.EnrollmentOrigin, t.HTTPTest) || !validOrigin(t.AgentOrigin, t.HTTPTest) ||
		len(t.Fingerprints) == 0 || len(t.Fingerprints) > 32 {
		return false
	}
	for _, f := range t.Fingerprints {
		if !validDigest(f) {
			return false
		}
	}
	return true
}

const publicFileLocation = "Use a regular file up to 64 KiB on a fixed or removable local drive. Copy from CD/DVD or a network share first; links and reparse points are not accepted. Wrong Downloads folder after UAC? Enter the full local path to the public JSON."

// Public file selection errors never include original paths or profile bytes.
var (
	ErrPublicFileBusy       = errors.New("public bootstrap file in use")
	ErrInvalidPublicProfile = errors.New("invalid public setup profile")
)

// Strip raw file errors (including user names and paths) at the read boundary.
// The selected file is public, but its path and the elevated account are not.
func publicFileError(err error) error {
	switch {
	case errors.Is(err, ErrPublicFileBusy) || isPublicFileBusy(err):
		return ErrPublicFileBusy
	case errors.Is(err, fs.ErrPermission):
		return fs.ErrPermission
	case errors.Is(err, fs.ErrNotExist):
		return fs.ErrNotExist
	default:
		return ErrConfiguration
	}
}

func publicFileHint(err error) string {
	switch err {
	case ErrPublicFileBusy:
		return "The public JSON or its folder is in use. Choose it again when it is available."
	case fs.ErrPermission:
		return "Windows denied access to the public JSON. Choose it from a local folder the setup account can already read. Do not change permissions or copy the secret invitation."
	case fs.ErrNotExist:
		return "The selected file or folder is no longer available. Choose the public JSON again by its full local path."
	default:
		return "Choose a regular public JSON file (1 byte to 64 KiB) on a fixed or removable local drive. Links, network shares and CD/DVD are not supported."
	}
}

// readPublicBootstrap never follows a final symlink/reparse point and never
// accepts a directory, pipe, device or more than 64 KiB. Windows adds local-disk
// and handle/reparse checks in openPublicFile. Nothing is written or logged.
func readPublicBootstrap(path string) ([]byte, error) {
	if !validPublicPath(path) {
		return nil, ErrConfiguration
	}
	f, err := openPublicFile(path)
	if err != nil {
		return nil, publicFileError(err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, publicFileError(err)
	}
	if !after.Mode().IsRegular() || after.Size() <= 0 || after.Size() > maxBootstrapBytes {
		return nil, ErrConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBootstrapBytes+1))
	if err != nil {
		return nil, publicFileError(err)
	}
	if len(data) == 0 || len(data) > maxBootstrapBytes || int64(len(data)) != after.Size() {
		return nil, ErrConfiguration
	}
	return data, nil
}

func provenance(c Config) string {
	return fmt.Sprintf("Version: %s    Architecture: %s\r\nSource revision / snapshot base: %s\r\nEmbedded service SHA-256: %s\r\nPREVIEW BUILD. Native Windows installation and reboot acceptance are unverified.\r\nSee the release manifest for complete source-input identity; the snapshot base alone is insufficient.",
		c.Version, c.Architecture, c.SourceCommit, c.PayloadSHA256)
}

// Only fixed labels and the two public, canonical comparison fields can enter
// the progress channel. Keep the four-character groups identical to the web UI.
func PairingProgress(fingerprint, code string) (string, error) {
	if !validDigest(fingerprint) || !validLowerHex(code, 32) {
		return "", ErrConfiguration
	}
	group := func(value string) string {
		parts := make([]string, 0, len(value)/4)
		for len(value) > 0 {
			parts = append(parts, value[:4])
			value = value[4:]
		}
		return strings.Join(parts, " ")
	}
	return pairingInstruction + " | Device fingerprint (SHA-256) | " + group(fingerprint) + " | Comparison code | " + group(code), nil
}

const pairingInstruction = "Return to Tracebolt in your browser. Compare both values before approving this PC."

func progressText(status string) string {
	if !strings.HasPrefix(status, pairingInstruction) {
		return status
	}
	// The hook accepts a single validated public line. Add line breaks only
	// inside the presenter, after validation.
	return strings.ReplaceAll(status, " | ", "\r\n\r\n")
}

func writeTrustValues(b *strings.Builder, t TrustPreview) {
	fmt.Fprintf(b, "Manager ID: %s\r\nEnrollment origin: %s\r\nAgent origin: %s\r\n", t.ManagerID, t.EnrollmentOrigin, t.AgentOrigin)
	for i, p := range t.Fingerprints {
		fmt.Fprintf(b, "Trust SHA-256 %d: %s\r\n", i+1, p)
	}
}

// Keep the default view readable without hiding, truncating, or replacing the
// values the operator must independently verify. Details exposes the unchanged
// complete profile, exact data categories, and optional-risk disclosures.
func reviewScreenText(c Config, t TrustPreview, readAdmin, details bool) string {
	if !readAdmin || details {
		return reviewText(reviewProfile(c, readAdmin), t)
	}
	var b strings.Builder
	b.WriteString("Read admin · 21 read scopes\r\n")
	b.WriteString("Device, software, network, storage, security, users and event history. Identifiers and selected messages may contain personal data or secrets.\r\n")
	if t.HTTPTest {
		b.WriteString("Isolated HTTP test: invitation and telemetry are plaintext. Manager replies can be forged.\r\n")
	}
	if t.AutomaticRenewal {
		b.WriteString("Optional renewal: seven-day certificates for the same identity and key.\r\n")
	}
	b.WriteString("\r\nVerify with your manager operator\r\n")
	writeTrustValues(&b, t)
	return b.String()
}

func reviewText(c Config, t TrustPreview) string {
	var b strings.Builder
	b.WriteString("PUBLIC TRUST COMPARISON\r\n")
	writeTrustValues(&b, t)
	b.WriteString("\r\nIndependently compare every value above with your authorized manager operator before checking the trust box. This does not replace the later device fingerprint comparison and manager approval.\r\n\r\n")
	if t.HTTPTest {
		b.WriteString("ISOLATED HTTP TEST: SEPARATE RISK APPROVAL REQUIRED\r\n")
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(c.HTTPDisclosure, "\r\n", "\n"), "\n", "\r\n"))
		b.WriteString("\r\n\r\n")
	}
	if t.AutomaticRenewal {
		b.WriteString("AUTOMATIC CERTIFICATE RENEWAL: SEPARATE APPROVAL REQUIRED\r\n")
		b.WriteString(c.AutomaticRenewalDisclosure)
		b.WriteString("\r\n\r\n")
	}
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(c.Disclosure, "\r\n", "\n"), "\n", "\r\n"))
	if t.AutomaticPairing {
		b.WriteString("\r\n\r\nSERVICE AND IDENTITY\r\nSetup creates a protected, persistent device identity and a LocalService Windows service. Startup stays disabled until activation and scope verification. Setup then enables automatic startup and requests Start.\r\n\r\nNo invitation token is needed. Compare both device values here and in the dashboard before approving this PC. Cancel may leave changes. Existing state is never adopted or reset.")
		return b.String()
	}
	if c.concise {
		b.WriteString("\r\n\r\nSERVICE AND IDENTITY\r\nInstall a LocalService Windows service with protected files and a persistent device identity. Startup stays disabled until manager approval and all selected grants are verified; Setup then enables automatic startup and requests Start.\r\n\r\nEnter the invitation only in the separate hidden-input console. Compare the device fingerprint and approve it in the manager. Keep both windows open until Setup finishes.\r\n\r\nCancel may leave durable changes for inspection. Existing state is never adopted or reset.")
		return b.String()
	}
	b.WriteString("\r\n\r\nSERVICE AND IDENTITY\r\nInstall a Windows service running as LocalService with its own service SID, protected local files and persistent device identity. The fresh coordinator keeps startup disabled until that identity is activated and all selected exact grants are verified; it then configures automatic startup and requests Start. Existing services, identities, grants or setup state block this fresh installer. No upgrade or recovery is performed.\r\n\r\nA separate local console will request the invitation with input hidden. Never paste the invitation into this wizard, a file, command line, environment variable or log. When the console shows the public device identity, compare it with the pending device and approve it separately in your manager dashboard while setup waits. Keep both windows open until the operation finishes. This wizard does not open a browser.\r\n\r\nCancellation after Install may leave durable changes. Existing files, identity and state are retained for inspection; cancellation is not rollback. HTTPS is the default. No transport downgrade or fallback is performed. An explicitly marked HTTP-test bootstrap requires its own plaintext-risk acknowledgement.")
	return b.String()
}

const installCompleted = "Service start requested. Open this PC in Tracebolt and check its latest report. First report and startup after reboot remain unverified."
const uninstallCompleted = "Service removal completed. Installed files, identity and state are retained. Manager identity has not been revoked."
const interruptedMessage = "The operation did not complete. Review the reported phase before any further action. Existing files, identity and state are retained. This wizard will not retry or reset it."

func readAdminAvailable(c Config, h Hooks) bool {
	return validDisclosure(c.ReadAdminDisclosure) && validDisclosure(c.ReadAdminHTTPDisclosure) && validDisclosure(c.ReadAdminSummary) && validDisclosure(c.ReadAdminHTTPSummary) && h.InstallReadAdmin != nil
}

// The configured fresh profile is fixed for this wizard. The current Setup
// supplies Read admin; legacy callers remain compatible internally. All actual
// consent stays unchecked, including after Back or choosing another bootstrap.
func freshFlow(c Config, h Hooks) flow {
	return flow{readAdmin: readAdminAvailable(c, h)}
}
func reviewProfile(c Config, readAdmin bool) Config {
	if readAdmin {
		c.Disclosure = c.ReadAdminDisclosure
		c.HTTPDisclosure = c.ReadAdminHTTPDisclosure
	}
	return c
}

func reviewPresentation(c Config, readAdmin, details bool) Config {
	c = reviewProfile(c, readAdmin)
	if readAdmin && !details {
		c.Disclosure, c.HTTPDisclosure = c.ReadAdminSummary, c.ReadAdminHTTPSummary
		c.concise = true
	}
	return c
}

func (f *flow) toggleDetails() bool {
	if f.page != pageReview || f.busy || f.attempted || !f.readAdmin {
		return false
	}
	f.details = !f.details
	return true
}
