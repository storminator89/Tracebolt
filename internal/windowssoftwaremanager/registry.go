package windowssoftwaremanager

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"

	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/lanconfig"
	"localrmm/internal/windowssoftwarejob"
)

const RegistryVersion = "tracebolt.windows-prepared-msi-manager-registry.v2"
const maxRegistryBytes = 65536

type RegistryConfig struct {
	Version     string   `json:"version"`
	Enabled     bool     `json:"enabled"`
	ManagerID   string   `json:"managerId"`
	ConfigFiles []string `json:"configFiles"`
}

func validRegistry(c RegistryConfig, limit int) bool {
	if c.Version != RegistryVersion || !c.Enabled || limit <= 0 || len(c.ConfigFiles) == 0 || len(c.ConfigFiles) > limit || len(c.ConfigFiles) > windowssoftwarejob.MaxDevices {
		return false
	}
	seen := map[string]bool{}
	for _, p := range c.ConfigFiles {
		if !validFileReference(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// SourceReferences is the first step of a read-only dependency inventory.
// Exactly one of Singleton or MemberFiles is present on success. A v2 source
// names only configs; parse each declared member with ParseMemberConfig to
// obtain its binding and private key/receipt references. There is no recursive
// registry expansion or directory discovery.
type SourceReferences struct {
	Singleton   *Config
	MemberFiles []string
}

// ParseSourceReferences reads only the supplied configuration bytes, not any
// referenced member, key, receipt or database. It cannot establish custody,
// freshness, filesystem identity, or a complete manager backup.
func ParseSourceReferences(raw []byte, managerID string, limit int) (SourceReferences, error) {
	if len(raw) == 0 || len(raw) > maxRegistryBytes || limit <= 0 ||
		!enrollmentcrypto.ValidID(managerID, "manager_") {
		return SourceReferences{}, ErrConfiguration
	}
	var head struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return SourceReferences{}, ErrConfiguration
	}
	if head.Version == ConfigVersion {
		c, err := ParseMemberConfig(raw, managerID)
		if err != nil {
			return SourceReferences{}, err
		}
		return SourceReferences{Singleton: &c}, nil
	}
	var c RegistryConfig
	if strictManagerObject(raw, &c) != nil || !validRegistry(c, limit) || c.ManagerID != managerID {
		return SourceReferences{}, ErrConfiguration
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, canonical) {
		return SourceReferences{}, ErrConfiguration
	}
	return SourceReferences{MemberFiles: c.ConfigFiles}, nil
}

type registrySnapshot struct {
	files      []string
	raw        []byte
	registered bool
}

// This operational layer, unlike the pure parser, checks protected files and
// published receipts. load later pins the actual member and key bytes again.
func registryConfigFilesSnapshot(path, managerID string, limit int) (registrySnapshot, error) {
	raw, err := lanconfig.ReadProtected(path, true, maxRegistryBytes)
	if err != nil {
		return registrySnapshot{}, ErrConfiguration
	}
	source, err := ParseSourceReferences(raw, managerID, limit)
	if err != nil {
		return registrySnapshot{}, err
	}
	if source.Singleton != nil {
		if checkSetupReceipt(*source.Singleton) != nil {
			return registrySnapshot{}, ErrConfiguration
		}
		return registrySnapshot{files: []string{path}, raw: raw}, nil
	}
	for _, p := range source.MemberFiles {
		body, err := lanconfig.ReadProtected(p, true, maxMemberBytes)
		if err != nil {
			return registrySnapshot{}, ErrConfiguration
		}
		entry, err := ParseMemberConfig(body, managerID)
		if err != nil || checkSetupReceipt(entry) != nil {
			return registrySnapshot{}, ErrConfiguration
		}
	}
	return registrySnapshot{files: source.MemberFiles, raw: raw, registered: true}, nil
}

// LoadRegistry never upgrades a v1 config. Legacy files retain the existing
// single-device loader; a v2 file must be explicitly supplied at startup.
func LoadRegistry(ctx context.Context, store *enrollmentstore.Store, path string, forbidden ...ed25519.PublicKey) (*windowssoftwarejob.Registry, error) {
	if store == nil || ctx == nil {
		return nil, ErrConfiguration
	}
	snapshot, e := registryConfigFilesSnapshot(path, store.Config().Binding.InstanceID, store.Config().RecordLimit)
	if e != nil {
		return nil, e
	}
	check := func() error {
		current, e := lanconfig.ReadProtected(path, true, maxRegistryBytes)
		if e != nil || !bytes.Equal(snapshot.raw, current) {
			return ErrConfiguration
		}
		return nil
	}
	managers := []*windowssoftwarejob.Manager{}
	fail := func(err error) (*windowssoftwarejob.Registry, error) {
		for _, m := range managers {
			m.Close()
		}
		return nil, err
	}
	for _, p := range snapshot.files {
		var m *windowssoftwarejob.Manager
		if !snapshot.registered {
			m, e = Load(ctx, store, p, forbidden...)
		} else {
			m, e = load(ctx, store, p, true, check, forbidden...)
		}
		if e != nil {
			return fail(e)
		}
		managers = append(managers, m)
	}
	if e = check(); e != nil {
		return fail(e)
	}
	registry, e := windowssoftwarejob.NewRegistry(managers)
	if e != nil {
		return fail(e)
	}
	return registry, nil
}
