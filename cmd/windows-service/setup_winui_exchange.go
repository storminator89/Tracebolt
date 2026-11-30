package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"localrmm/internal/windowssetupui"
)

const (
	winUIRequestMax  = 16 << 10
	winUIResponseMax = 64 << 10
	winUIPathMax     = 4 << 10
)

type winUIRequest struct {
	op        string
	path      string
	approvals windowssetupui.Approvals
	confirmed bool
}

// This is a flat, closed command vocabulary. Reject duplicate fields, ignored
// flags, null booleans, trailing data, and invalid UTF-8 before any action.
func decodeWinUIRequest(raw []byte) (winUIRequest, bool) {
	var req winUIRequest
	if len(raw) == 0 || len(raw) > winUIRequestMax || !utf8.Valid(raw) {
		return req, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return req, false
	}
	fields := make(map[string]json.RawMessage, 7)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return req, false
		}
		name, ok := token.(string)
		if !ok {
			return req, false
		}
		switch name {
		case "op", "path", "scope", "service", "identity", "compared", "http", "renewal", "confirmed":
		default:
			return req, false
		}
		if _, duplicate := fields[name]; duplicate {
			return req, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return req, false
		}
		fields[name] = value
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return req, false
	}
	if _, err := dec.Token(); err != io.EOF || json.Unmarshal(fields["op"], &req.op) != nil {
		return req, false
	}
	switch req.op {
	case "init", "review", "back", "cancel", "sessionEnd", "poll":
		return req, len(fields) == 1
	case "select":
		if len(fields) != 2 || json.Unmarshal(fields["path"], &req.path) != nil || len(req.path) == 0 || len(req.path) > winUIPathMax {
			return req, false
		}
		// encoding/json substitutes RuneError for a malformed surrogate. Do not
		// allow that substitution to select a different native file.
		return req, strings.IndexFunc(req.path, func(r rune) bool { return r == utf8.RuneError || unicode.IsControl(r) }) < 0
	case "install":
		return req, len(fields) == 7 &&
			winUIBool(fields["scope"], &req.approvals.Scope) &&
			winUIBool(fields["service"], &req.approvals.Service) &&
			winUIBool(fields["identity"], &req.approvals.Identity) &&
			winUIBool(fields["compared"], &req.approvals.Compared) &&
			winUIBool(fields["http"], &req.approvals.HTTP) &&
			winUIBool(fields["renewal"], &req.approvals.Renewal)
	case "remove":
		return req, len(fields) == 2 && winUIBool(fields["confirmed"], &req.confirmed)
	default:
		return req, false
	}
}

func winUIBool(raw json.RawMessage, target *bool) bool {
	switch string(raw) {
	case "true":
		*target = true
		return true
	case "false":
		*target = false
		return true
	default:
		return false
	}
}

type winUISession interface {
	SelectFile(path string) error
	Review() bool
	Back() bool
	Install(windowssetupui.Approvals) bool
	Remove(confirmed bool) bool
	Cancel() bool
	SessionEnd() bool
	Snapshot() windowssetupui.SessionSnapshot
}

type winUIResponse struct {
	OK              bool                            `json:"ok"`
	Code            string                          `json:"code,omitempty"`
	MutationEnabled bool                            `json:"mutationEnabled"`
	State           *windowssetupui.SessionSnapshot `json:"state,omitempty"`
}

type winUIBackend struct {
	mu             sync.Mutex
	newSession     func() (winUISession, error)
	session        winUISession
	allowMutations bool
}

func (b *winUIBackend) exchange(raw []byte) []byte {
	req, ok := decodeWinUIRequest(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	resp := winUIResponse{MutationEnabled: b.allowMutations}
	if !ok {
		resp.Code = "invalid_request"
	} else {
		resp.Code = b.dispatch(req)
		resp.OK = resp.Code == ""
		if b.session != nil {
			state := b.session.Snapshot()
			resp.State = &state
		}
	}
	data, err := json.Marshal(resp)
	if err != nil || len(data) > winUIResponseMax {
		// Never leak pin, path or raw hook output via serialization diagnostics.
		return []byte(`{"ok":false,"code":"response_unavailable","mutationEnabled":false}`)
	}
	return data
}

// dispatch is called with the bridge lock held. The session owns its own
// approval, one-shot, worker and cancellation boundaries. The bridge is not a
// policy substitute and has no hook access.
func (b *winUIBackend) dispatch(req winUIRequest) string {
	if req.op == "install" || req.op == "remove" {
		if !b.allowMutations {
			return "distribution_unverified"
		}
	}
	if req.op == "init" {
		if b.session != nil {
			return ""
		}
		if b.newSession == nil {
			return "package_invalid"
		}
		s, err := b.newSession()
		if err != nil || s == nil {
			return "package_invalid"
		}
		b.session = s
		return ""
	}
	if b.session == nil {
		return "not_initialized"
	}
	accepted := false
	switch req.op {
	case "select":
		if err := b.session.SelectFile(req.path); err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return "file_missing"
			case errors.Is(err, fs.ErrPermission):
				return "file_permission"
			case errors.Is(err, windowssetupui.ErrPublicFileBusy):
				return "file_busy"
			case errors.Is(err, windowssetupui.ErrInvalidPublicProfile):
				return "profile_invalid"
			default:
				return "selection_rejected"
			}
		}
		accepted = true
	case "review":
		accepted = b.session.Review()
	case "back":
		accepted = b.session.Back()
	case "install":
		accepted = b.session.Install(req.approvals)
	case "remove":
		accepted = b.session.Remove(req.confirmed)
	case "cancel":
		if !b.session.Cancel() {
			return "stopping"
		}
		accepted = true
	case "sessionEnd":
		if !b.session.SessionEnd() {
			return "stopping"
		}
		accepted = true
	case "poll":
		accepted = true
	}
	if !accepted {
		return "transition_rejected"
	}
	return ""
}
