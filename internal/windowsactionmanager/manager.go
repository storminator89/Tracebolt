// Package actionmanager binds the fixed service workflow to an existing manager
// ledger and separately provisioned command key. Construction provisions nothing.
package windowsactionmanager

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstate"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/keyvalidation"
	"localrmm/internal/lanconfig"
	"localrmm/internal/serviceactionconfig"
	"localrmm/internal/windowsaction"
	"localrmm/internal/windowsactionjob"
	"sync"
	"time"
)

const ConfigVersion = serviceactionconfig.WindowsVersion

var ErrConfiguration = errors.New("windows_service_actions_configuration_invalid")

// Keep domain-specific config types while sharing the byte-level contract.
type Config serviceactionconfig.Config

type signingKey struct {
	mu     sync.RWMutex
	bytes  ed25519.PrivateKey
	closed bool
}
type Manager struct {
	store  *enrollmentstore.Store
	config Config
	path   string
	raw    []byte
	key    *signingKey
	now    func() time.Time
}

func (Manager) String() string               { return "windowsactionmanager.Manager{secrets:redacted}" }
func (m Manager) Format(f fmt.State, _ rune) { io.WriteString(f, m.String()) }
func (Manager) MarshalJSON() ([]byte, error) { return []byte(`{"secretsRedacted":true}`), nil }
func Profile(profile string) string          { return serviceactionconfig.Profile(profile) }
func validConfig(c Config) bool              { return serviceactionconfig.Config(c).ValidFor(ConfigVersion) }

func Load(ctx context.Context, store *enrollmentstore.Store, path string, forbidden ...ed25519.PublicKey) (*Manager, error) {
	if store == nil || path == "" || store.Config().Binding.CollectionProfile != enrollmentcrypto.CollectionProfileWindowsInventory {
		return nil, ErrConfiguration
	}
	raw, e := lanconfig.ReadProtected(path, true, serviceactionconfig.MaxBytes)
	if e != nil {
		return nil, ErrConfiguration
	}
	binding := store.Config().Binding
	parsed, e := serviceactionconfig.Parse(raw, ConfigVersion, binding.InstanceID, binding.Profile)
	if e != nil {
		return nil, ErrConfiguration
	}
	c := Config(parsed)
	key, e := lanconfig.ReadProtected(c.PrivateKeyFile, true, ed25519.PrivateKeySize)
	if e != nil || len(key) != ed25519.PrivateKeySize {
		return nil, ErrConfiguration
	}
	defer clear(key)
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(derived, key) || !keyvalidation.Ed25519(derived.Public().(ed25519.PublicKey)) {
		return nil, ErrConfiguration
	}
	for _, other := range forbidden {
		if bytes.Equal(derived.Public().(ed25519.PublicKey), other) {
			return nil, ErrConfiguration
		}
	}
	if e = store.OpenWindowsServiceActions(ctx, derived.Public().(ed25519.PublicKey)); e != nil {
		return nil, e
	}
	return &Manager{store: store, config: c, path: path, raw: bytes.Clone(raw), key: &signingKey{bytes: bytes.Clone(key)}, now: func() time.Time { return time.Now().UTC() }}, nil
}
func (m *Manager) Close() {
	if m == nil || m.key == nil {
		return
	}
	m.key.mu.Lock()
	defer m.key.mu.Unlock()
	m.key.closed = true
	clear(m.key.bytes)
}

func (m *Manager) Matches(s *enrollmentstore.Store) bool { return m != nil && m.store == s }
func (m *Manager) TransportProfile() string {
	if m == nil {
		return ""
	}
	return m.config.TransportProfile
}
func (m *Manager) Now() time.Time { return m.now().UTC() }
func (m *Manager) live() error {
	if m == nil || m.key == nil {
		return ErrConfiguration
	}
	m.key.mu.RLock()
	defer m.key.mu.RUnlock()
	return m.liveLocked()
}
func (m *Manager) liveLocked() error {
	if m.store == nil || m.key.closed || !validConfig(m.config) || len(m.key.bytes) != ed25519.PrivateKeySize {
		return ErrConfiguration
	}
	b, e := lanconfig.ReadProtected(m.path, true, serviceactionconfig.MaxBytes)
	if e != nil || !bytes.Equal(b, m.raw) {
		return ErrConfiguration
	}
	k, e := lanconfig.ReadProtected(m.config.PrivateKeyFile, true, ed25519.PrivateKeySize)
	defer clear(k)
	if e != nil || !bytes.Equal(k, m.key.bytes) {
		return ErrConfiguration
	}
	return nil
}

func (m *Manager) keyPublic() ed25519.PublicKey {
	if m == nil || m.key == nil {
		return nil
	}
	m.key.mu.RLock()
	defer m.key.mu.RUnlock()
	if m.key.closed || len(m.key.bytes) != ed25519.PrivateKeySize {
		return nil
	}
	return bytes.Clone(m.key.bytes.Public().(ed25519.PublicKey))
}
func (m *Manager) sign(p windowsaction.Permit) ([]byte, error) {
	if m == nil || m.key == nil {
		return nil, ErrConfiguration
	}
	m.key.mu.RLock()
	defer m.key.mu.RUnlock()
	if e := m.liveLocked(); e != nil {
		return nil, e
	}
	b, e := windowsaction.SigningMessage(p)
	if e != nil {
		return nil, e
	}
	return windowsaction.Encode(p, ed25519.Sign(m.key.bytes, b))
}

// ViewAt returns the exact trusted timestamp used by the durable observation.
// Callers must not resample it to expose an uncommitted expiry transition.
func (m *Manager) ViewAt(ctx context.Context, device string) (windowsactionjob.Record, time.Time, error) {
	if m == nil {
		return windowsactionjob.Record{}, time.Time{}, ErrConfiguration
	}
	now := m.Now()
	return m.store.WindowsServiceActionView(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), device, now)
}
func (m *Manager) View(ctx context.Context, device string) (windowsactionjob.Record, error) {
	record, _, err := m.ViewAt(ctx, device)
	return record, err
}

func (m *Manager) Preview(ctx context.Context, device, actor, target, operation string) (windowsactionjob.Record, error) {
	if e := m.live(); e != nil {
		return windowsactionjob.Record{}, e
	}
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return windowsactionjob.Record{}, windowsaction.ErrUnavailable
	}
	return m.store.PreviewWindowsServiceAction(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), device, "action_"+hex.EncodeToString(b[:]), actor, target, operation, m.Now())
}
func (m *Manager) Approve(ctx context.Context, device, id, digest, actor string) (windowsactionjob.Record, error) {
	if e := m.live(); e != nil {
		return windowsactionjob.Record{}, e
	}
	return m.store.ApproveWindowsServiceAction(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), device, id, digest, actor, m.Now(), m.sign)
}
func (m *Manager) Report(ctx context.Context, id, hash string, c windowsaction.Capabilities) error {
	if e := m.live(); e != nil {
		return e
	}
	return m.store.ReportWindowsServiceActions(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), id, hash, c, m.Now())
}
func (m *Manager) Peek(ctx context.Context, id, hash string) (windowsactionjob.Delivery, error) {
	if m == nil {
		return windowsactionjob.Delivery{}, ErrConfiguration
	}
	return m.store.PeekWindowsServiceAction(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), id, hash, m.Now())
}
func (m *Manager) Claim(ctx context.Context, id, hash string, i windowsaction.Identity) (windowsactionjob.Grant, error) {
	if e := m.live(); e != nil {
		return windowsactionjob.Grant{}, e
	}
	return m.store.ClaimWindowsServiceAction(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), id, hash, i, m.Now())
}
func (m *Manager) Accept(ctx context.Context, id, hash string, result windowsaction.Result) error {
	if m == nil {
		return ErrConfiguration
	}
	return m.store.AcceptWindowsServiceAction(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), id, hash, result, m.Now())
}
func (m *Manager) Available() bool { return m.live() == nil }

func (m *Manager) MatchesBinding(b enrollmentstate.Binding) bool {
	return m != nil && m.store != nil && m.store.Config().Binding == b
}

// InspectConfiguration reads already provisioned protected material and returns
// public metadata only. It provisions nothing and clears its private copy.
func InspectConfiguration(path, managerID, profile string, forbidden ...ed25519.PublicKey) (Config, ed25519.PublicKey, error) {
	raw, e := lanconfig.ReadProtected(path, true, serviceactionconfig.MaxBytes)
	if e != nil {
		return Config{}, nil, ErrConfiguration
	}
	parsed, e := serviceactionconfig.Parse(raw, ConfigVersion, managerID, profile)
	if e != nil {
		return Config{}, nil, ErrConfiguration
	}
	c := Config(parsed)
	key, e := lanconfig.ReadProtected(c.PrivateKeyFile, true, ed25519.PrivateKeySize)
	defer clear(key)
	if e != nil || len(key) != ed25519.PrivateKeySize {
		return Config{}, nil, ErrConfiguration
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(derived, key) || !keyvalidation.Ed25519(derived.Public().(ed25519.PublicKey)) {
		return Config{}, nil, ErrConfiguration
	}
	pub := bytes.Clone(derived.Public().(ed25519.PublicKey))
	for _, other := range forbidden {
		if bytes.Equal(pub, other) {
			return Config{}, nil, ErrConfiguration
		}
	}
	return c, pub, nil
}

// PublicKey returns only the detached Windows command pin for domain separation.
func (m *Manager) PublicKey() ed25519.PublicKey { return m.keyPublic() }

// ViewExpectedAt preserves the reviewed identity through the enrollment read.
// It advances only the existing durable observation floor, never action authority.
func (m *Manager) ViewExpectedAt(ctx context.Context, device, expectedBinding string) (windowsactionjob.Record, time.Time, error) {
	if m == nil {
		return windowsactionjob.Record{}, time.Time{}, ErrConfiguration
	}
	return m.store.WindowsServiceActionViewExpected(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), device, expectedBinding, m.Now())
}

func (m *Manager) PreviewExpected(ctx context.Context, device, actor, target, operation, expectedBinding string) (windowsactionjob.Record, error) {
	if !windowsaction.ValidDigest(expectedBinding) {
		return windowsactionjob.Record{}, windowsaction.ErrInvalid
	}
	if err := m.live(); err != nil {
		return windowsactionjob.Record{}, err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return windowsactionjob.Record{}, windowsaction.ErrUnavailable
	}
	return m.store.PreviewWindowsServiceActionExpected(enrollmentstore.WithOverviewClock(ctx, m.Now), m.keyPublic(), device, "action_"+hex.EncodeToString(b[:]), actor, target, operation, expectedBinding, m.Now())
}
