package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"sync"
	"testing"

	"localrmm/internal/windowssetupui"
)

func TestWinUIExchangeRejectsAmbiguousCommands(t *testing.T) {
	for _, raw := range [][]byte{
		nil,
		[]byte("[]"),
		[]byte("{}"),
		[]byte(`{"op":null}`),
		[]byte(`{"op":"INIT"}`),
		[]byte(`{"op":"init","op":"select"}`),
		[]byte(`{"op":"init","\u006fp":"poll"}`),
		[]byte(`{"op":"init","path":""}`),
		[]byte(`{"op":"review","secret":"field not supported"}`),
		[]byte(`{"op":"sessionEnd","confirmed":true}`),
		[]byte(`{"op":"poll"} {}`),
		[]byte(`{"op":"select","path":null}`),
		[]byte(`{"op":"select","path":"x\u0000y"}`),
		[]byte(`{"op":"select","path":"bad\ud800"}`),
		[]byte(`{"op":"select","path":"` + strings.Repeat("a", winUIPathMax+1) + `"}`),
		[]byte(`{"op":"install","scope":true,"service":true,"identity":true,"compared":true,"http":null,"renewal":false}`),
		[]byte(`{"op":"install","scope":true,"service":true,"identity":true,"compared":true,"renewal":false}`),
		[]byte(`{"op":"remove","confirmed":"true"}`),
		[]byte(`{"op":"remove","path":"/anything"}`),
		append([]byte(`{"op":"select","path":"`), 0xff, '"', '}'),
		[]byte(strings.Repeat(" ", winUIRequestMax) + `{"op":"init"}`),
	} {
		if _, accepted := decodeWinUIRequest(raw); accepted {
			t.Fatalf("ambiguous request accepted (length %d)", len(raw))
		}
	}

	request, ok := decodeWinUIRequest([]byte(`{"op":"install","service":true,"scope":true,"identity":false,"compared":false,"http":false,"renewal":true}`))
	if !ok || request.approvals != (windowssetupui.Approvals{Scope: true, Service: true, Renewal: true}) {
		t.Fatalf("unexpected normalized request: %+v", request)
	}
}

type fakeWinUISession struct {
	selectedPath string
	trace        []string
	approvals    windowssetupui.Approvals
	confirmed    bool
	selectErr    error
	allowed      bool
}

func (s *fakeWinUISession) SelectFile(path string) error {
	s.selectedPath = path
	s.trace = append(s.trace, "select")
	return s.selectErr
}

func (s *fakeWinUISession) record(call string) bool {
	s.trace = append(s.trace, call)
	return s.allowed
}

func (s *fakeWinUISession) Review() bool     { return s.record("review") }
func (s *fakeWinUISession) Back() bool       { return s.record("back") }
func (s *fakeWinUISession) Cancel() bool     { return s.record("cancel") }
func (s *fakeWinUISession) SessionEnd() bool { return s.record("sessionEnd") }

func (s *fakeWinUISession) Install(a windowssetupui.Approvals) bool {
	s.approvals = a
	return s.record("install")
}

func (s *fakeWinUISession) Remove(confirmed bool) bool {
	s.confirmed = confirmed
	return s.record("remove")
}

func (*fakeWinUISession) Snapshot() windowssetupui.SessionSnapshot {
	return windowssetupui.SessionSnapshot{}
}

func TestWinUIExchangeDefaultGateNeverDispatchesPrivilegedCommands(t *testing.T) {
	fake := &fakeWinUISession{allowed: true}
	constructed := 0
	b := winUIBackend{newSession: func() (winUISession, error) {
		constructed++
		return fake, nil
	}}
	install := `{"op":"install","scope":true,"service":true,"identity":true,"compared":true,"http":false,"renewal":false}`
	remove := `{"op":"remove","confirmed":true}`
	for _, input := range []string{install, remove, `{"op":"init"}`, install, remove} {
		response := readWinUIResponse(t, &b, input)
		if response.MutationEnabled || (input != `{"op":"init"}` && (response.OK || response.Code != "distribution_unverified")) {
			t.Fatalf("publication gate did not fail closed: %+v", response)
		}
	}
	if len(fake.trace) != 0 || constructed != 1 {
		t.Fatal("publication gate allowed privileged dispatch or lazy init")
	}
}

func TestWinUIExchangeDispatchAndRedaction(t *testing.T) {
	fake := &fakeWinUISession{allowed: true, selectErr: errors.New("fixture private path")}
	b := winUIBackend{allowMutations: true, newSession: func() (winUISession, error) { return fake, nil }}
	if r := readWinUIResponse(t, &b, `{"op":"poll"}`); r.Code != "not_initialized" {
		t.Fatalf("poll started a session: %+v", r)
	}
	if r := readWinUIResponse(t, &b, `{"op":"init"}`); !r.OK || !r.MutationEnabled || r.State == nil {
		t.Fatalf("unexpected initialized response: %+v", r)
	}
	raw := b.exchange([]byte(`{"op":"select","path":"C:\\private-name\\setup.json"}`))
	if strings.Contains(string(raw), "private") || fake.selectedPath != `C:\private-name\setup.json` {
		t.Fatalf("file path echoed or not forwarded as an exact private path")
	}
	if r := readWinUIResponse(t, &b, `{"op":"select","path":"other"}`); r.OK || r.Code != "selection_rejected" {
		t.Fatalf("selection error not bounded: %+v", r)
	}
	for _, input := range []string{
		`{"op":"review"}`, `{"op":"back"}`, `{"op":"install","scope":true,"service":true,"identity":true,"compared":true,"http":false,"renewal":true}`,
		`{"op":"cancel"}`, `{"op":"sessionEnd"}`, `{"op":"remove","confirmed":true}`, `{"op":"poll"}`,
	} {
		if r := readWinUIResponse(t, &b, input); !r.OK || r.State == nil {
			t.Fatalf("unexpected bridge response: %+v", r)
		}
	}
	if strings.Join(fake.trace, ",") != "select,select,review,back,install,cancel,sessionEnd,remove" ||
		fake.approvals != (windowssetupui.Approvals{Scope: true, Service: true, Identity: true, Compared: true, Renewal: true}) || !fake.confirmed {
		t.Fatalf("wrong typed dispatch: %+v", fake)
	}
}

// The raw filesystem error can contain the Windows account name and file path.
func TestWinUIExchangeReturnsActionableSelectionErrorsWithoutPaths(t *testing.T) {
	const path = "sensitive-fixture"
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"missing", fs.ErrNotExist, "file_missing"},
		{"unreadable", fs.ErrPermission, "file_permission"},
		{"busy", windowssetupui.ErrPublicFileBusy, "file_busy"},
		{"invalid profile data", windowssetupui.ErrInvalidPublicProfile, "profile_invalid"},
		{"unsupported path", windowssetupui.ErrConfiguration, "selection_rejected"},
		{"unrecognized", errors.New("sensitive unknown failure"), "selection_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeWinUISession{selectErr: &fs.PathError{Op: "open", Path: path, Err: tc.err}}
			backend := winUIBackend{session: fake}
			raw := backend.exchange([]byte(`{"op":"select","path":"sensitive-fixture"}`))
			var r winUIResponse
			if json.Unmarshal(raw, &r) != nil || r.OK || r.Code != tc.code || r.State == nil ||
				r.State.Selected || r.MutationEnabled || strings.Contains(string(raw), "sensitive") {
				t.Fatalf("unexpected public response for %s", tc.name)
			}
		})
	}
}

func TestWinUIExchangeConcurrentInitIsNotReset(t *testing.T) {
	fake := &fakeWinUISession{}
	calls := 0
	b := winUIBackend{newSession: func() (winUISession, error) {
		calls++
		return fake, nil
	}}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { b.exchange([]byte(`{"op":"init"}`)) })
	}
	wg.Wait()
	if calls != 1 || b.session != fake {
		t.Fatal("reinit did not preserve one session")
	}
}

func TestWinUIExchangeCloseWaitsForCleanup(t *testing.T) {
	fake := &fakeWinUISession{}
	b := winUIBackend{session: fake}
	for _, command := range []string{"cancel", "sessionEnd"} {
		r := readWinUIResponse(t, &b, `{"op":"`+command+`"}`)
		if r.OK || r.Code != "stopping" || r.State == nil {
			t.Fatalf("expected pending cleanup with state: %+v", r)
		}
	}
}

func readWinUIResponse(t *testing.T, backend *winUIBackend, input string) winUIResponse {
	t.Helper()
	raw := backend.exchange([]byte(input))
	var result winUIResponse
	if len(raw) > winUIResponseMax || json.Unmarshal(raw, &result) != nil {
		t.Fatalf("native bridge response invalid; length %d", len(raw))
	}
	return result
}
