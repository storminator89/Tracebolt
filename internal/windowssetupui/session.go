// A presenter uses this session only inside the verified setup process. It does
// not authenticate a presenter, verify its distribution, or acquire elevation.
package windowssetupui

import (
	"context"
	"sync"
)

// Approvals are distinct operator decisions for the current reviewed selection.
type Approvals struct {
	Scope, Service, Identity, Compared, HTTP, Renewal bool
}

type SessionTrust struct {
	ManagerID        string   `json:"managerId"`
	EnrollmentOrigin string   `json:"enrollmentOrigin"`
	AgentOrigin      string   `json:"agentOrigin"`
	Fingerprints     []string `json:"fingerprints"`
	HTTPTest         bool     `json:"httpTest"`
	AutomaticRenewal bool     `json:"automaticRenewal"`
	AutomaticPairing bool     `json:"automaticPairing,omitempty"`
}

// SessionSnapshot exposes only validated public data and finite status values.
type SessionSnapshot struct {
	Page              string        `json:"page"`
	Selected          bool          `json:"selected"`
	SelectedSource    string        `json:"selectedSource,omitempty"`
	ReadAdmin         bool          `json:"readAdmin"`
	Trust             *SessionTrust `json:"trust,omitempty"`
	Provenance        string        `json:"provenance"`
	Disclosure        string        `json:"disclosure,omitempty"`
	HTTPDisclosure    string        `json:"httpDisclosure,omitempty"`
	RenewalDisclosure string        `json:"renewalDisclosure,omitempty"`
	Operation         string        `json:"operation,omitempty"`
	Busy              bool          `json:"busy"`
	Attempted         bool          `json:"attempted"`
	Finished          bool          `json:"finished"`
	CancelRequested   bool          `json:"cancelRequested"`
	Progress          []string      `json:"progress,omitempty"`
	Outcome           string        `json:"outcome,omitempty"`
	Note              string        `json:"note,omitempty"`
}

type Session struct {
	mu       sync.Mutex
	config   Config
	hooks    Hooks
	flow     flow
	source   string
	progress []string
	cancel   context.CancelFunc
}

func NewSession(c Config, h Hooks) (*Session, error) {
	if !validConfig(c, h) {
		return nil, ErrConfiguration
	}
	s := &Session{config: c, hooks: h, flow: freshFlow(c, h)}
	if err := selectInitialBootstrap(&s.flow, c, h); err != nil {
		return nil, err
	}
	s.config.InitialPublicBootstrap = nil
	if len(s.flow.bootstrap) != 0 {
		s.source = "embedded"
	}
	return s, nil
}

// SelectFile only reads the bounded local public profile. The reviewed bytes
// are copied into the shared consent flow; Apply never opens this path again.
func (s *Session) SelectFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.flow.clearSelection() {
		return ErrConfiguration
	}
	s.source = ""
	raw, err := readPublicBootstrap(path)
	if err != nil {
		return err
	}
	preview, err := s.hooks.Preview(append([]byte(nil), raw...))
	if err != nil || !previewAllowed(s.config, preview) || s.flow.selectBootstrap(raw, preview) != nil {
		return ErrInvalidPublicProfile
	}
	s.source = "file"
	return nil
}

// SelectLocalAdjacent selects only the same single, name-bound local profile
// that the existing native wizard can select. An unusable candidate is ignored.
func (s *Session) SelectLocalAdjacent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if selectAdjacentSession(s) {
		s.source = "adjacent"
	}
}

func (s *Session) Review() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flow.next()
}

func (s *Session) Back() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flow.back()
}

type setupAction func(context.Context, []byte, func(string)) error

// resolveAction is shared by both presenters. No hook is called on this path.
func (f *flow) resolveAction(c Config, h Hooks, kind operation) setupAction {
	if kind == opUninstall && h.Uninstall != nil {
		return func(ctx context.Context, _ []byte, progress func(string)) error { return h.Uninstall(ctx, progress) }
	}
	if kind != opInstall || !f.canInstall() || f.readAdmin && !readAdminAvailable(c, h) {
		return nil
	}
	var hook func(context.Context, []byte, bool, func(string)) error
	ack := f.httpApproved()
	switch {
	case f.trust.AutomaticRenewal && f.readAdmin:
		hook, ack = h.InstallReadAdminRenewable, f.renewalAcknowledged
	case f.trust.AutomaticRenewal:
		hook, ack = h.InstallRenewable, f.renewalAcknowledged
	case f.readAdmin:
		hook = h.InstallReadAdmin
	default:
		hook = h.Install
	}
	if hook == nil {
		return nil
	}
	return func(ctx context.Context, raw []byte, progress func(string)) error {
		return hook(ctx, raw, ack, progress)
	}
}

func (s *Session) Install(a Approvals) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flow.page != pageReview || s.flow.busy || s.flow.attempted ||
		a.HTTP != s.flow.trust.HTTPTest || a.Renewal != s.flow.trust.AutomaticRenewal {
		return false
	}
	s.flow.scope, s.flow.service, s.flow.identity, s.flow.compared = a.Scope, a.Service, a.Identity, a.Compared
	s.flow.httpAcknowledged, s.flow.renewalAcknowledged = a.HTTP, a.Renewal
	started := s.start(opInstall, false)
	if !started {
		s.flow.clearConsent()
	}
	return started
}

func (s *Session) Remove(confirmed bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.start(opUninstall, confirmed)
}

func (s *Session) start(kind operation, confirmed bool) bool {
	action := s.flow.resolveAction(s.config, s.hooks, kind)
	if action == nil || !s.flow.begin(kind, confirmed) {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	raw := append([]byte(nil), s.flow.bootstrap...)
	s.progress = []string{"Starting the confirmed operation…"}
	go func() {
		err := action(ctx, raw, s.reportProgress)
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.flow.complete(err)
		s.cancel = nil
	}()
	return true
}

func (s *Session) reportProgress(status string) {
	if !publicLine(status, 512) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.flow.busy {
		return
	}
	const limit = 8
	if len(s.progress) == limit {
		copy(s.progress, s.progress[1:])
		s.progress = s.progress[:limit-1]
	}
	s.progress = append(s.progress, status)
}

// Cancel and SessionEnd return true only when the window may close. A false
// result means the hook still owns cleanup and must be polled to completion.
func (s *Session) Cancel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ready := s.flow.requestClose()
	if !ready && s.cancel != nil {
		s.cancel()
	}
	return ready
}

func (s *Session) SessionEnd() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ready := s.flow.allowSessionEnd()
	if !ready && s.cancel != nil {
		s.cancel()
	}
	return ready
}

func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := &s.flow
	out := SessionSnapshot{
		Page: "input", Selected: len(f.bootstrap) != 0, SelectedSource: s.source,
		ReadAdmin: f.readAdmin, Provenance: provenance(s.config), Busy: f.busy,
		Attempted: f.attempted, Finished: f.finished, CancelRequested: f.cancelRequested,
		Progress: append([]string(nil), s.progress...),
	}
	if f.page == pageReview {
		out.Page = "review"
	}
	if f.page == pageOperation {
		out.Page = "operation"
	}
	if out.Selected {
		t := f.trust
		out.Trust = &SessionTrust{t.ManagerID, t.EnrollmentOrigin, t.AgentOrigin, append([]string(nil), t.Fingerprints...), t.HTTPTest, t.AutomaticRenewal, t.AutomaticPairing}
	}
	if f.page == pageReview {
		profile := reviewProfile(s.config, f.readAdmin)
		out.Disclosure = profile.Disclosure
		if f.trust.HTTPTest {
			out.HTTPDisclosure = profile.HTTPDisclosure
		}
		if f.trust.AutomaticRenewal {
			out.RenewalDisclosure = profile.AutomaticRenewalDisclosure
		}
	}
	switch f.operation {
	case opInstall:
		out.Operation = "install"
	case opUninstall:
		out.Operation = "remove"
	}
	if f.finished {
		out.Note = f.finishedNote()
		switch {
		case f.result != nil:
			out.Outcome = "incomplete"
		case f.operation == opInstall:
			out.Outcome = "start_requested"
		case f.operation == opUninstall:
			out.Outcome = "removal_confirmed"
		}
	} else if f.busy && f.cancelRequested {
		out.Note = f.stoppingNote()
	}
	return out
}
