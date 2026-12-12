package lanclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"localrmm/internal/lantrust"
	"localrmm/internal/windowssetup"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

func TestWindowsSetupCompatibilityResponseBoundedAndExact(t *testing.T) {
	for _, kind := range []string{"exact", "old", "mismatch", "large", "encoding", "cookie", "type", "ambiguous-type", "ambiguous-encoding", "redirect", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			want := windowssetup.Expected("manager_00000000000000000000000000000001", "https://manager.example", "https://agent.example")
			body, _ := json.Marshal(want)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != windowssetup.CapabilitiesPath || r.Method != "GET" || r.ContentLength != 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unsafe request")
				}
				w.Header().Set("Content-Type", "application/json")
				switch kind {
				case "old":
					w.WriteHeader(404)
				case "mismatch":
					body = []byte(strings.ReplaceAll(string(body), "agent.example", "other.example"))
				case "large":
					body = []byte(strings.Repeat("x", 2049))
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "cookie":
					w.Header().Set("Set-Cookie", "fixture")
				case "type":
					w.Header().Set("Content-Type", "text/html")
				case "ambiguous-type":
					w.Header().Add("Content-Type", "text/html")
				case "ambiguous-encoding":
					w.Header().Add("Content-Encoding", "")
					w.Header().Add("Content-Encoding", "gzip")
				case "redirect":
					w.Header().Set("Location", "https://other.example")
					w.WriteHeader(307)
				case "duplicate":
					body = []byte(strings.Replace(string(body), `"schemaVersion":`, `"schemaVersion":"fixture","schemaVersion":`, 1))
				}
				w.Write(body)
			}))
			defer server.Close()
			c := server.Client()
			// Match newHTTPClient: inspect the advertised encoding before any
			// automatic decompression changes the headers or body.
			c.Transport.(*http.Transport).DisableCompression = true
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			err := checkWindowsSetupManager(context.Background(), c, server.URL, want)
			var expectedError error
			switch kind {
			case "exact":
			case "duplicate", "mismatch":
				expectedError = windowssetup.ErrManagerContract
			default:
				expectedError = windowssetup.ErrManagerResponse
			}
			if err != expectedError || err != nil && !errors.Is(err, windowssetup.ErrCompatibility) {
				t.Fatal("wrong result", kind, err)
			}
		})
	}
}

func TestWindowsSetupRequestFailuresRemainPublic(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV10("manager", "https://manager.example", "https://agent.example")
	const private = "private-transport-marker"
	for _, tc := range []struct {
		name           string
		cause, failure error
		body           bool
	}{
		{"TLS verification", &tls.CertificateVerificationError{Err: errors.New(private)}, windowssetup.ErrManagerCertificate, false},
		{"policy", lantrust.ErrCertificate, windowssetup.ErrManagerCertificate, false},
		{"timeout", context.DeadlineExceeded, windowssetup.ErrManagerTimeout, false},
		{"body timeout", context.DeadlineExceeded, windowssetup.ErrManagerTimeout, true},
		{"interrupted body", io.ErrUnexpectedEOF, windowssetup.ErrManagerTransport, true},
		{"untrusted text is not a diagnosis", errors.New("certificate timeout"), windowssetup.ErrManagerTransport, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				cause := fmt.Errorf("%s: %w", private, tc.cause)
				if !tc.body {
					return nil, cause
				}
				raw, _ := json.Marshal(want)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(cause)))}, nil
			})}
			err := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
			if calls != 1 || err != tc.failure || !errors.Is(err, windowssetup.ErrCompatibility) || errors.Is(err, tc.cause) || strings.Contains(err.Error(), private) {
				t.Fatal("expected one check and only the bounded public error")
			}
		})
	}
}

func TestWindowsSetupTransportDoesNotBroadenProofTransport(t *testing.T) {
	calls := 0
	next := setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
	})
	transport := &publicBootstrapTransport{origin: "https://manager.example", authority: "manager.example", path: windowssetup.CapabilitiesPath, next: next}
	for _, path := range []string{windowssetup.CapabilitiesPath, "/v2/windows/enrollment/claim", "/v2/enrollment/bootstrap/invite_00000000000000000000000000000001"} {
		r, _ := http.NewRequest("GET", "https://manager.example"+path, nil)
		resp, e := transport.RoundTrip(r)
		if resp != nil {
			resp.Body.Close()
		}
		if (e == nil) != (path == windowssetup.CapabilitiesPath) {
			t.Fatal("route widened")
		}
	}
	if calls != 1 {
		t.Fatal("invalid reached network")
	}
	if c, e := NewWindowsSetupHTTPClient("http://127.0.0.1", "tls", nil); e == nil {
		c.CloseIdleConnections()
		t.Fatal("HTTP accepted")
	}
}

type setupRoundTripFunc func(*http.Request) (*http.Response, error)

func (f setupRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWindowsSetupExplicitHTTPProfileKeepsOriginalTransport(t *testing.T) {
	var origin string
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		raw, _ := json.Marshal(windowssetup.Expected("manager_00000000000000000000000000000001", origin, origin))
		w.Write(raw)
	}))
	defer server.Close()
	origin = server.URL
	expected := windowssetup.Expected("manager_00000000000000000000000000000001", origin, origin)
	if CheckWindowsSetupManager(context.Background(), origin, "http-test", nil, expected) != nil || calls != 1 {
		t.Fatal("explicit HTTP test not supported")
	}
	for _, profile := range []string{"tls", "", "unknown"} {
		if CheckWindowsSetupManager(context.Background(), origin, profile, nil, expected) != windowssetup.ErrManagerProfile {
			t.Fatal("implicit downgrade accepted")
		}
	}
	if CheckWindowsSetupManager(context.Background(), origin, "http-test", []byte("CA"), expected) != windowssetup.ErrManagerProfile {
		t.Fatal("HTTP accepted mixed TLS trust")
	}
	if calls != 1 {
		t.Fatal("invalid selection reached network")
	}
}

func TestReadAdminSetupTransportUsesSeparateExactPublicPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdmin("manager_00000000000000000000000000000001", "http://127.0.0.1", "http://127.0.0.1")
	for _, legacy := range []bool{false, true} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPath || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			if legacy {
				response.SetupContract = windowssetup.FreshReadContract
			}
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) == legacy || calls != 1 {
			t.Fatal("wrong contract admitted", legacy, e)
		}
	}
	c, e := newWindowsSetupHTTPClient("http://127.0.0.1", "http-test", nil, windowssetup.ReadAdminCapabilitiesPath)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.ReadAdminCapabilitiesPath, windowssetup.CapabilitiesPath, "/v2/enrollment/claim"} {
		r, _ := http.NewRequest("GET", "http://127.0.0.1"+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPath) {
			t.Fatal("transport route widened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}

func TestReadAdminV2SetupTransportUsesBodylessDistinctPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV2("manager", "http://127.0.0.1", "http://127.0.0.1")
	for _, contract := range []string{windowssetup.FreshReadContract, windowssetup.ReadAdminContract, windowssetup.ReadAdminContractV2} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPathV2 || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			response.SetupContract = contract
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) != (contract == windowssetup.ReadAdminContractV2) || calls != 1 {
			t.Fatal("wrong contract admitted", contract, e)
		}
	}
	c, e := newWindowsSetupHTTPClient(want.EnrollmentOrigin, "http-test", nil, windowssetup.ReadAdminCapabilitiesPathV2)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.CapabilitiesPath, windowssetup.ReadAdminCapabilitiesPath, windowssetup.ReadAdminCapabilitiesPathV2, "/v2/windows/enrollment/claim"} {
		r, _ := http.NewRequest("GET", want.EnrollmentOrigin+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPathV2) {
			t.Fatal("route broadened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}

func TestReadAdminV3SetupTransportUsesBodylessDistinctPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV3("manager", "http://127.0.0.1", "http://127.0.0.1")
	for _, contract := range []string{windowssetup.FreshReadContract, windowssetup.ReadAdminContract, windowssetup.ReadAdminContractV3} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPathV3 || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			response.SetupContract = contract
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) != (contract == windowssetup.ReadAdminContractV3) || calls != 1 {
			t.Fatal("wrong contract admitted", contract, e)
		}
	}
	c, e := newWindowsSetupHTTPClient(want.EnrollmentOrigin, "http-test", nil, windowssetup.ReadAdminCapabilitiesPathV3)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.CapabilitiesPath, windowssetup.ReadAdminCapabilitiesPath, windowssetup.ReadAdminCapabilitiesPathV3, "/v2/windows/enrollment/claim"} {
		r, _ := http.NewRequest("GET", want.EnrollmentOrigin+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPathV3) {
			t.Fatal("route broadened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}

func TestReadAdminV4SetupTransportUsesBodylessDistinctPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV4("manager", "http://127.0.0.1", "http://127.0.0.1")
	for _, contract := range []string{windowssetup.FreshReadContract, windowssetup.ReadAdminContract, windowssetup.ReadAdminContractV2, windowssetup.ReadAdminContractV3, windowssetup.ReadAdminContractV4} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPathV4 || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			response.SetupContract = contract
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) != (contract == windowssetup.ReadAdminContractV4) || calls != 1 {
			t.Fatal("wrong contract admitted", contract, e)
		}
	}
	c, e := newWindowsSetupHTTPClient(want.EnrollmentOrigin, "http-test", nil, windowssetup.ReadAdminCapabilitiesPathV4)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.CapabilitiesPath, windowssetup.ReadAdminCapabilitiesPath, windowssetup.ReadAdminCapabilitiesPathV2, windowssetup.ReadAdminCapabilitiesPathV3, windowssetup.ReadAdminCapabilitiesPathV4, "/v2/windows/enrollment/claim"} {
		r, _ := http.NewRequest("GET", want.EnrollmentOrigin+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPathV4) {
			t.Fatal("route broadened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}

func TestReadAdminV5SetupTransportUsesBodylessDistinctPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV5("manager", "http://127.0.0.1", "http://127.0.0.1")
	for _, contract := range []string{windowssetup.FreshReadContract, windowssetup.ReadAdminContract, windowssetup.ReadAdminContractV2, windowssetup.ReadAdminContractV3, windowssetup.ReadAdminContractV4, windowssetup.ReadAdminContractV5} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPathV5 || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			response.SetupContract = contract
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) != (contract == windowssetup.ReadAdminContractV5) || calls != 1 {
			t.Fatal("wrong contract admitted", contract, e)
		}
	}
	c, e := newWindowsSetupHTTPClient(want.EnrollmentOrigin, "http-test", nil, windowssetup.ReadAdminCapabilitiesPathV5)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.CapabilitiesPath, windowssetup.ReadAdminCapabilitiesPath, windowssetup.ReadAdminCapabilitiesPathV2, windowssetup.ReadAdminCapabilitiesPathV3, windowssetup.ReadAdminCapabilitiesPathV4, windowssetup.ReadAdminCapabilitiesPathV5, "/v2/windows/enrollment/claim"} {
		r, _ := http.NewRequest("GET", want.EnrollmentOrigin+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPathV5) {
			t.Fatal("route broadened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}

func TestReadAdminV6SetupTransportUsesBodylessDistinctPath(t *testing.T) {
	want := windowssetup.ExpectedReadAdminV6("manager", "http://127.0.0.1", "http://127.0.0.1")
	for _, contract := range []string{windowssetup.FreshReadContract, windowssetup.ReadAdminContract, windowssetup.ReadAdminContractV2, windowssetup.ReadAdminContractV3, windowssetup.ReadAdminContractV4, windowssetup.ReadAdminContractV5, windowssetup.ReadAdminContractV6} {
		calls := 0
		c := &http.Client{Transport: setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != windowssetup.ReadAdminCapabilitiesPathV6 || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unsafe compatibility request")
			}
			response := want
			response.SetupContract = contract
			raw, _ := json.Marshal(response)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		e := checkWindowsSetupManager(context.Background(), c, want.EnrollmentOrigin, want)
		if (e == nil) != (contract == windowssetup.ReadAdminContractV6) || calls != 1 {
			t.Fatal("wrong contract admitted", contract, e)
		}
	}
	c, e := newWindowsSetupHTTPClient(want.EnrollmentOrigin, "http-test", nil, windowssetup.ReadAdminCapabilitiesPathV6)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*publicBootstrapTransport)
	calls := 0
	tr.next = setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, path := range []string{windowssetup.CapabilitiesPath, windowssetup.ReadAdminCapabilitiesPath, windowssetup.ReadAdminCapabilitiesPathV2, windowssetup.ReadAdminCapabilitiesPathV3, windowssetup.ReadAdminCapabilitiesPathV4, windowssetup.ReadAdminCapabilitiesPathV5, windowssetup.ReadAdminCapabilitiesPathV6, "/v2/windows/enrollment/claim"} {
		r, _ := http.NewRequest("GET", want.EnrollmentOrigin+path, nil)
		response, e := tr.RoundTrip(r)
		if response != nil {
			response.Body.Close()
		}
		if (e == nil) != (path == windowssetup.ReadAdminCapabilitiesPathV6) {
			t.Fatal("route broadened")
		}
	}
	if calls != 1 {
		t.Fatal("foreign request reached network")
	}
}
