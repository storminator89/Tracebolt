// Package windowssoftwaremanager opens explicitly provisioned prepared-MSI job
// source state. Load never creates keys or grants; the explicit local setup
// command is the separate create-only provisioning entry point.
package windowssoftwaremanager

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"localrmm/internal/actionpermit"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/lanconfig"
	"localrmm/internal/windowssoftwarejob"
)

const ConfigVersion = "tracebolt.windows-prepared-msi-manager-config.v1"

const maxMemberBytes = 8192

var ErrConfiguration = errors.New("windows_software_manager_configuration_invalid")

type Config struct {
	Version                 string                     `json:"version"`
	Enabled                 bool                       `json:"enabled"`
	Binding                 windowssoftwarejob.Binding `json:"binding"`
	PrivateKeyFile          string                     `json:"privateKeyFile"`
	SetupReceiptFile        string                     `json:"setupReceiptFile,omitempty"`
	SetupPlanDigest         string                     `json:"setupPlanDigest,omitempty"`
	SetupRegistrationDigest string                     `json:"setupRegistrationDigest,omitempty"`
}

// A file reference names a possible file, not just a lexically clean path.
// Symlinks, permissions and file type remain the protected reader’s job.
func validFileReference(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Dir(p) != p && !strings.ContainsRune(p, 0)
}

func validConfig(c Config) bool {
	return c.Version == ConfigVersion && c.Enabled && windowssoftwarejob.ValidBinding(c.Binding) &&
		validFileReference(c.PrivateKeyFile) && (!hasSetupReceipt(c) || validFileReference(c.SetupReceiptFile) && c.SetupReceiptFile != c.PrivateKeyFile &&
		actionpermit.ValidDigest(c.SetupPlanDigest) && actionpermit.ValidDigest(c.SetupRegistrationDigest))
}

// ParseMemberConfig describes one prepared-MSI ledger binding and its key and
// optional setup receipt references. It performs no I/O. Pass the manager ID
// of the selected Windows TLS enrollment configuration, never an ID inferred
// from this document. The references are private metadata, not trusted files.
// Legacy receipt-free configs need not be canonical; setup receipts bind the
// exact canonical config. Neither successful parsing nor a digest grants access.
func ParseMemberConfig(raw []byte, managerID string) (Config, error) {
	var c Config
	if len(raw) == 0 || len(raw) > maxMemberBytes || strictManagerObject(raw, &c) != nil ||
		!validConfig(c) || c.Binding.ManagerID != managerID {
		return Config{}, ErrConfiguration
	}
	if hasSetupReceipt(c) {
		canonical, err := json.Marshal(c)
		if err != nil || !bytes.Equal(raw, canonical) {
			return Config{}, ErrConfiguration
		}
	}
	return c, nil
}

func Load(ctx context.Context, store *enrollmentstore.Store, path string, forbidden ...ed25519.PublicKey) (*windowssoftwarejob.Manager, error) {
	return load(ctx, store, path, false, nil, forbidden...)
}
func load(ctx context.Context, store *enrollmentstore.Store, path string, registered bool, registryCheck func() error, forbidden ...ed25519.PublicKey) (*windowssoftwarejob.Manager, error) {
	if store == nil || ctx == nil || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || store.Config().Binding.Profile != "tls" || store.Config().Binding.CollectionProfile != enrollmentcrypto.CollectionProfileWindowsInventory {
		return nil, ErrConfiguration
	}
	raw, e := lanconfig.ReadProtected(path, true, maxMemberBytes)
	if e != nil {
		return nil, ErrConfiguration
	}
	c, e := ParseMemberConfig(raw, store.Config().Binding.InstanceID)
	if e != nil || checkSetupReceipt(c) != nil {
		return nil, ErrConfiguration
	}
	key, e := lanconfig.ReadProtected(c.PrivateKeyFile, true, ed25519.PrivateKeySize)
	if e != nil || len(key) != ed25519.PrivateKeySize {
		return nil, ErrConfiguration
	}
	defer clear(key)
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(derived, key) {
		return nil, ErrConfiguration
	}
	keyHash := sha256.Sum256(key)
	for _, other := range forbidden {
		if bytes.Equal(derived.Public().(ed25519.PublicKey), other) {
			return nil, ErrConfiguration
		}
	}
	if e = store.OpenWindowsSoftwareJobs(ctx, derived.Public().(ed25519.PublicKey)); e != nil {
		return nil, e
	}
	check := func() error {
		if registryCheck != nil {
			if e := registryCheck(); e != nil {
				return e
			}
		}
		current, e := lanconfig.ReadProtected(path, true, maxMemberBytes)
		if e != nil || !bytes.Equal(current, raw) {
			return ErrConfiguration
		}
		loaded, e := lanconfig.ReadProtected(c.PrivateKeyFile, true, ed25519.PrivateKeySize)
		defer clear(loaded)
		if e != nil || len(loaded) != ed25519.PrivateKeySize || sha256.Sum256(loaded) != keyHash {
			return ErrConfiguration
		}
		if checkSetupReceipt(c) != nil {
			return ErrConfiguration
		}
		return nil
	}
	var m *windowssoftwarejob.Manager
	if registered {
		m, e = windowssoftwarejob.OpenRegisteredTransactional(ctx, store, c.Binding, derived, time.Now, check)
	} else {
		m, e = windowssoftwarejob.OpenTransactional(ctx, store, c.Binding, derived, time.Now, check)
	}
	if e != nil {
		return nil, e
	}
	for _, other := range forbidden {
		if bytes.Equal(m.ExecutorPublicKey(), other) {
			m.Close()
			return nil, ErrConfiguration
		}
	}
	return m, nil
}

func hasSetupReceipt(c Config) bool {
	return c.SetupReceiptFile != "" || c.SetupPlanDigest != "" || c.SetupRegistrationDigest != ""
}

// Setup-created configs cannot activate from a partial finalization. The exact
// receipt binds the reviewed plan, public registration, and canonical config.
func checkSetupReceipt(c Config) error {
	if !hasSetupReceipt(c) {
		return nil
	}
	if !validConfig(c) {
		return ErrConfiguration
	}
	var receipt setupComplete
	if _, e := canonicalRead(c.SetupReceiptFile, &receipt); e != nil {
		return ErrConfiguration
	}
	raw, _ := json.Marshal(c)
	if receipt.Version != SetupPlanVersion || receipt.PlanDigest != c.SetupPlanDigest || receipt.RegistrationDigest != c.SetupRegistrationDigest || receipt.ConfigurationDigest != actionpermit.Digest(raw) {
		return ErrConfiguration
	}
	return nil
}
