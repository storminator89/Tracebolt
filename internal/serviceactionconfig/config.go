// Package serviceactionconfig parses the manager-side service action configs
// without opening keys or stores. Linux and Windows use distinct versions and
// their enrollment ledgers remain separate.
package serviceactionconfig

import (
	"errors"
	"path/filepath"
	"strings"

	"localrmm/internal/actionhelper"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/lanconfig"
)

const (
	LinuxVersion   = "tracebolt.service-actions-config.v1"
	WindowsVersion = "tracebolt.windows-service-actions-config.v1"
	MaxBytes       = 4096
)

var ErrConfiguration = errors.New("invalid service action configuration")

type Config struct {
	Version              string `json:"version"`
	Enabled              bool   `json:"enabled"`
	ManagerID            string `json:"managerId"`
	TransportProfile     string `json:"transportProfile"`
	HTTPTestAcknowledged bool   `json:"httpTestAcknowledged"`
	PrivateKeyFile       string `json:"privateKeyFile"`
}

func Profile(profile string) string {
	switch profile {
	case lanconfig.TLS:
		return actionhelper.ProductionTLS
	case lanconfig.HTTPTest:
		return actionhelper.DisposableHTTPTest
	default:
		return ""
	}
}

func (c Config) ValidFor(version string) bool {
	p := c.PrivateKeyFile
	return (version == LinuxVersion || version == WindowsVersion) && c.Version == version && c.Enabled &&
		enrollmentcrypto.ValidID(c.ManagerID, "manager_") && filepath.IsAbs(p) && filepath.Clean(p) == p &&
		filepath.Dir(p) != p && !strings.ContainsRune(p, 0) &&
		((c.TransportProfile == actionhelper.ProductionTLS && !c.HTTPTestAcknowledged) ||
			(c.TransportProfile == actionhelper.DisposableHTTPTest && c.HTTPTestAcknowledged))
}

// Parse checks the exact selected domain, manager ID and LAN profile against
// independently supplied expectations. The returned key reference is private
// metadata, not trusted file custody or permission to use a key. Parsing
// neither discovers the associated ledger nor validates its current state.
func Parse(raw []byte, version, managerID, lanProfile string) (Config, error) {
	var c Config
	if len(raw) == 0 || len(raw) > MaxBytes ||
		lanconfig.StrictObject(raw, &c, "version", "enabled", "managerId", "transportProfile", "httpTestAcknowledged", "privateKeyFile") != nil ||
		!c.ValidFor(version) || c.ManagerID != managerID || c.TransportProfile != Profile(lanProfile) {
		return Config{}, ErrConfiguration
	}
	return c, nil
}
