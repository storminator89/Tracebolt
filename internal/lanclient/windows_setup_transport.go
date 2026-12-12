package lanclient

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"localrmm/internal/lantrust"
	"localrmm/internal/windowssetup"
	"net"
	"net/http"
)

// NewWindowsSetupHTTPClient uses the existing explicit-CA, destination-vetted,
// no-proxy/no-redirect transport with exactly one public bodyless GET. The
// placeholder is only constructor validation; no invitation is transmitted.
func NewWindowsSetupHTTPClient(origin, profile string, serverCAPEM []byte) (*http.Client, error) {
	return newWindowsSetupHTTPClient(origin, profile, serverCAPEM, windowssetup.CapabilitiesPath)
}
func newWindowsSetupHTTPClient(origin, profile string, serverCAPEM []byte, path string) (*http.Client, error) {
	if path != windowssetup.CapabilitiesPath && path != windowssetup.ReadAdminCapabilitiesPath && path != windowssetup.ReadAdminCapabilitiesPathV2 && path != windowssetup.ReadAdminCapabilitiesPathV3 && path != windowssetup.ReadAdminCapabilitiesPathV4 && path != windowssetup.ReadAdminCapabilitiesPathV5 && path != windowssetup.ReadAdminCapabilitiesPathV6 && path != windowssetup.ReadAdminCapabilitiesPathV7 && path != windowssetup.ReadAdminCapabilitiesPathV8 && path != windowssetup.ReadAdminCapabilitiesPathV9 && path != windowssetup.ReadAdminCapabilitiesPathV10 {
		return nil, ErrConfiguration
	}
	c, err := NewPublicBootstrapHTTPClient(origin, profile, serverCAPEM, "invite_00000000000000000000000000000001")
	if err != nil {
		return nil, err
	}
	t, ok := c.Transport.(*publicBootstrapTransport)
	if !ok {
		c.CloseIdleConnections()
		return nil, ErrConfiguration
	}
	t.path = path
	return c, nil
}

// CheckWindowsSetupManager performs one bounded public request, before any
// endpoint files, persistent key, service or grants are created.
func CheckWindowsSetupManager(ctx context.Context, origin, profile string, serverCAPEM []byte, expected windowssetup.Capabilities) error {
	if ctx == nil {
		return windowssetup.ErrCompatibility
	}
	path, err := windowssetup.CapabilityPath(expected)
	if err != nil {
		return windowssetup.ErrCompatibility
	}
	c, err := newWindowsSetupHTTPClient(origin, profile, serverCAPEM, path)
	if err != nil {
		return windowssetup.ErrManagerProfile
	}
	defer c.CloseIdleConnections()
	return checkWindowsSetupManager(ctx, c, origin, expected)
}
func checkWindowsSetupManager(ctx context.Context, c *http.Client, origin string, expected windowssetup.Capabilities) error {
	path, err := windowssetup.CapabilityPath(expected)
	if err != nil {
		return windowssetup.ErrCompatibility
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return windowssetup.ErrCompatibility
	}
	r.Header.Set("Accept", "application/json")
	response, err := c.Do(r)
	if err != nil {
		return setupRequestFailure(err)
	}
	defer response.Body.Close()
	// Header.Get looks at the first value only. A second conflicting type
	// or encoding must not turn an ambiguous reply into a successful check.
	types := response.Header.Values("Content-Type")
	if response.StatusCode != http.StatusOK || len(types) != 1 || types[0] != "application/json" ||
		len(response.Header.Values("Content-Encoding")) != 0 || len(response.Header.Values("Set-Cookie")) != 0 ||
		response.ContentLength > 2048 {
		return windowssetup.ErrManagerResponse
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2049))
	if err != nil {
		return setupRequestFailure(err)
	}
	if len(raw) > 2048 {
		return windowssetup.ErrManagerResponse
	}
	if windowssetup.Match(raw, expected) != nil {
		return windowssetup.ErrManagerContract
	}
	return nil
}

func setupRequestFailure(err error) error {
	var verification *tls.CertificateVerificationError
	var network net.Error
	switch {
	case errors.As(err, &verification), errors.Is(err, lantrust.ErrCertificate):
		return windowssetup.ErrManagerCertificate
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return windowssetup.ErrManagerTimeout
	default:
		return windowssetup.ErrManagerTransport
	}
}
