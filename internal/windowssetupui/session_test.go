package windowssetupui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func sessionFixture() (Config, Hooks) {
	c, h := readAdminUIFixture()
	c.Version, c.SourceCommit, c.Architecture, c.PayloadSHA256 = "fixture", "source", "amd64", strings.Repeat("ab", 32)
	h.Preview = func([]byte) (TrustPreview, error) { return fixtureTrust(), nil }
	h.Install = func(context.Context, []byte, bool, func(string)) error { return nil }
	h.Uninstall = func(context.Context, func(string)) error { return nil }
	return c, h
}

func waitSession(t *testing.T, s *Session, predicate func(SessionSnapshot) bool) SessionSnapshot {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		state := s.Snapshot()
		if predicate(state) {
			return state
		}
		select {
		case <-deadline:
			t.Fatalf("session did not reach state, got %+v", state)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestSetupSessionReviewedBytesAndConsent(t *testing.T) {
	c, h := sessionFixture()
	var empty bool
	h.Preview = func(raw []byte) (TrustPreview, error) {
		empty = len(raw) == 0
		raw[0] = '!'
		return fixtureTrust(), nil
	}
	used := make(chan []byte, 1)
	h.InstallReadAdmin = func(_ context.Context, raw []byte, http bool, progress func(string)) error {
		if http {
			return errors.New("unexpected HTTP")
		}
		progress("Waiting for manager approval.")
		progress("potential unsafe path\nC:\\Users")
		used <- raw
		return nil
	}
	s, err := NewSession(c, h)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(`{"public":"fixture"}`)
	path := filepath.Join(t.TempDir(), "bootstrap.json")
	if runtime.GOOS == "windows" {
		// Use a synthetically embedded selection for portability on CI runners
		// whose temporary directory may not satisfy the protected Windows reader.
		c.InitialPublicBootstrap = input
		s, err = NewSession(c, h)
	} else if err = os.WriteFile(path, input, 0600); err == nil {
		err = s.SelectFile(path)
		if err == nil {
			err = os.WriteFile(path, []byte("replacement"), 0600)
		}
	}
	if err != nil || empty || !s.Review() {
		t.Fatalf("public review unavailable: %v", err)
	}
	view := s.Snapshot()
	if !view.ReadAdmin || !view.Selected || view.Trust == nil || view.Page != "review" || view.Disclosure == "" {
		t.Fatalf("incomplete public view: %+v", view)
	}
	view.Trust.Fingerprints[0] = "modified"
	if !s.Back() || !s.Review() || s.Snapshot().Trust.Fingerprints[0] != fixtureTrust().Fingerprints[0] {
		t.Fatal("the public snapshot modified the reviewed selection")
	}
	for mask := 0; mask < 15; mask++ {
		approval := Approvals{Scope: mask&1 != 0, Service: mask&2 != 0, Identity: mask&4 != 0, Compared: mask&8 != 0}
		if s.Install(approval) || s.Snapshot().Attempted {
			t.Fatal("accepted partial approval")
		}
	}
	all := Approvals{Scope: true, Service: true, Identity: true, Compared: true}
	wrongTransport := all
	wrongTransport.HTTP = true
	if s.Install(wrongTransport) || !s.Install(all) || s.Install(all) || s.Remove(true) {
		t.Fatal("install decisions or single attempt guard broken")
	}
	select {
	case got := <-used:
		if !bytes.Equal(got, input) {
			t.Fatal("install did not receive exactly the original reviewed bytes")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("setup hook not invoked")
	}
	view = waitSession(t, s, func(v SessionSnapshot) bool { return v.Finished })
	if view.Busy || view.Outcome != "start_requested" || strings.Contains(strings.Join(view.Progress, " "), "unsafe path") {
		t.Fatalf("completion or diagnostics invalid: %+v", view)
	}
}

func TestRejectedProfileContentClearsPreviousSelection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows runner temp paths may not satisfy the protected local file reader")
	}
	c, h := sessionFixture()
	c.InitialPublicBootstrap = []byte("valid embedded fixture")
	h.Preview = func(raw []byte) (TrustPreview, error) {
		if string(raw) == "invalid replacement" {
			return TrustPreview{}, errors.New("internal preview detail")
		}
		return fixtureTrust(), nil
	}
	s, err := NewSession(c, h)
	if err != nil || !s.Snapshot().Selected {
		t.Fatal("expected initial selection")
	}
	path := filepath.Join(t.TempDir(), "replacement.json")
	if err := os.WriteFile(path, []byte("invalid replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.SelectFile(path); err != ErrInvalidPublicProfile {
		t.Fatal("invalid replacement should return only the public content category")
	}
	if state := s.Snapshot(); state.Selected || state.Trust != nil || state.SelectedSource != "" || s.Review() {
		t.Fatal("the rejected replacement retained a reviewable previous selection")
	}
}

func TestSetupSessionApprovalModes(t *testing.T) {
	for _, http := range []bool{false, true} {
		t.Run(map[bool]string{false: "renewal", true: "http-test"}[http], func(t *testing.T) {
			c, h := sessionFixture()
			c.InitialPublicBootstrap = []byte("fixture")
			c.AutomaticRenewalDisclosure = "Explicit same-key renewal consent."
			h.Preview = func([]byte) (TrustPreview, error) {
				trust := fixtureTrust()
				trust.HTTPTest, trust.AutomaticRenewal = http, !http
				if http {
					trust.EnrollmentOrigin = strings.Replace(trust.EnrollmentOrigin, "https:", "http:", 1)
					trust.AgentOrigin = strings.Replace(trust.AgentOrigin, "https:", "http:", 1)
				}
				return trust, nil
			}
			called := make(chan string, 1)
			h.InstallReadAdmin = func(_ context.Context, _ []byte, ack bool, _ func(string)) error {
				if ack {
					called <- "http-test"
				}
				return nil
			}
			h.InstallReadAdminRenewable = func(_ context.Context, _ []byte, ack bool, _ func(string)) error {
				if ack {
					called <- "renewal"
				}
				return nil
			}
			s, err := NewSession(c, h)
			if err != nil || !s.Review() {
				t.Fatalf("cannot review: %v", err)
			}
			result := s.Snapshot()
			if http != (result.HTTPDisclosure != "") || http == (result.RenewalDisclosure != "") {
				t.Fatal("mandatory conditional disclosure missing or inappropriate")
			}
			all := Approvals{Scope: true, Service: true, Identity: true, Compared: true}
			if s.Install(all) {
				t.Fatal("accepted missing extra approval")
			}
			all.HTTP, all.Renewal = http, !http
			if !s.Install(all) {
				t.Fatal("rejected valid additional approval")
			}
			select {
			case which := <-called:
				if (which == "http-test") != http {
					t.Fatal("wrong hook")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("missing acknowledgement or wrong callback")
			}
			waitSession(t, s, func(v SessionSnapshot) bool { return v.Finished })
		})
	}
}

func TestSetupSessionRemovalWaitsForWorkerAndRetainsFailure(t *testing.T) {
	c, h := sessionFixture()
	cancelSeen, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	h.Uninstall = func(ctx context.Context, progress func(string)) error {
		<-ctx.Done()
		close(cancelSeen)
		<-release
		progress("Removal remained incomplete.")
		return errors.New("never publish this raw error")
	}
	s, err := NewSession(c, h)
	if err != nil || !s.Cancel() || s.Remove(false) {
		t.Fatal("initial removal or close state is invalid")
	}
	if !s.Remove(true) || s.SessionEnd() {
		t.Fatal("session end did not preserve active worker")
	}
	select {
	case <-cancelSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("hook did not receive cancellation")
	}
	state := s.Snapshot()
	if !state.Busy || !state.CancelRequested || state.Finished || !strings.Contains(state.Note, "Windows asked Setup") || s.Cancel() {
		t.Fatalf("cleanup not retained: %+v", state)
	}
	unblock()
	state = waitSession(t, s, func(v SessionSnapshot) bool { return v.Finished })
	if state.Busy || state.Outcome != "incomplete" || !s.Cancel() || s.Remove(true) ||
		strings.Contains(strings.Join(state.Progress, " "), "never publish") {
		t.Fatalf("inaccurate removal outcome: %+v", state)
	}
}
