//go:build linux

package enrollmentconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/lanconfig"
)

func TestParseConfigWithoutProtectedMaterial(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		SchemaVersion: SchemaVersion, Profile: lanconfig.HTTPTest,
		InstanceID: "manager_" + strings.Repeat("1", 32), ExpectedIssuerFingerprint: strings.Repeat("a", 64),
		IssuerCertificateFile: filepath.Join(dir, "issuer.pem"),
		IssuerPrivateKeyFile:  filepath.Join(dir, "issuer.key"), IssuerRootFile: filepath.Join(dir, "root.pem"),
	}
	lan := lanconfig.Config{
		SchemaVersion: lanconfig.SchemaVersion, Profile: lanconfig.HTTPTest,
		OperatorListen: "127.0.0.1:8443", AgentListen: "127.0.0.1:8444",
		OperatorOrigin: "http://127.0.0.1:8443", AgentOrigin: "http://127.0.0.1:8444",
		AgentClientCAFile: cfg.IssuerCertificateFile, OperatorAuthFile: filepath.Join(dir, "auth.json"),
		StateDirectory: filepath.Join(dir, "state"), WebDirectory: filepath.Join(dir, "web"), InsecureHTTPAcknowledged: true,
	}
	marshal := func(c Config) []byte {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := marshal(cfg)
	want := cfg
	want.CollectionProfile = enrollmentcrypto.CollectionProfile
	got, err := ParseConfig(raw, lan)
	if err != nil || got != want {
		t.Fatal("valid configuration must resolve dependencies without loading them")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("parsing created state")
	}
	configPath := filepath.Join(dir, "enrollment.json")
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath, lanconfig.Material{Config: lan}, time.Time{}); !errors.Is(err, ErrConfiguration) {
		t.Fatal("runtime loader must still require protected material")
	}
	invalid := map[string][]byte{
		"oversize":  append(bytes.Repeat([]byte(" "), maxConfigBytes), raw...),
		"trailing":  append(bytes.Clone(raw), []byte(" {}")...),
		"duplicate": append([]byte(`{"profile":"http-test",`), raw[1:]...),
		"unknown":   append([]byte(`{"futureOption":true,`), raw[1:]...),
	}
	for name, mutate := range map[string]func(*Config){
		"unknown schema":    func(c *Config) { c.SchemaVersion = "future" },
		"relative key":      func(c *Config) { c.IssuerPrivateKeyFile = "issuer.key" },
		"bootstrap in HTTP": func(c *Config) { c.BootstrapServerCAFile = filepath.Join(dir, "bootstrap.pem") },
		"profile mismatch":  func(c *Config) { c.Profile = lanconfig.TLS },
		"wrong collection":  func(c *Config) { c.CollectionProfile = enrollmentcrypto.CollectionProfileWindowsInventory },
		"renewal in HTTP":   func(c *Config) { c.SchemaVersion = RenewableSchemaVersion; c.AutomaticRenewal = true },
	} {
		changed := cfg
		mutate(&changed)
		invalid[name] = marshal(changed)
	}
	for name, bad := range invalid {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseConfig(bad, lan); !errors.Is(err, ErrConfiguration) || got != (Config{}) {
				t.Fatal("invalid configuration must not disclose partial dependencies")
			}
		})
	}
	tlsLAN := lan
	tlsLAN.Profile, tlsLAN.InsecureHTTPAcknowledged = lanconfig.TLS, false
	tlsLAN.OperatorOrigin, tlsLAN.AgentOrigin = "https://operator.example:8443", "https://agent.example:8444"
	tlsLAN.TLSCertificateFile, tlsLAN.TLSPrivateKeyFile = filepath.Join(dir, "manager.pem"), filepath.Join(dir, "manager.key")
	tlsCfg := cfg
	tlsCfg.Profile, tlsCfg.SchemaVersion, tlsCfg.AutomaticRenewal = lanconfig.TLS, RenewableSchemaVersion, true
	if _, err := ParseConfig(marshal(tlsCfg), tlsLAN); !errors.Is(err, ErrConfiguration) {
		t.Fatal("TLS requires a bootstrap CA reference")
	}
	tlsCfg.BootstrapServerCAFile = filepath.Join(dir, "bootstrap.pem")
	if got, err := ParseConfig(marshal(tlsCfg), tlsLAN); err != nil || got.BootstrapServerCAFile != tlsCfg.BootstrapServerCAFile || !got.AutomaticRenewal {
		t.Fatal("renewable TLS config must resolve dependencies without files")
	}
}
