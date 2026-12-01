package windowsupdatemanager

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"localrmm/internal/actionpermit"
)

func TestWindowsUpdateSourceReferencesWithoutIO(t *testing.T) {
	f, _, _ := finalSetupFixture(t)
	b := f.plan.Registration.Consent.Binding
	root := t.TempDir()
	path := filepath.Join(root, "first.json")
	missingKey := filepath.Join(root, "absent.key")
	config := Config{Version: ConfigVersion, Enabled: true, Binding: b, PrivateKeyFile: missingKey}
	member, _ := json.Marshal(config)
	legacy := append([]byte(" \n"), member...)
	src, err := ParseSourceReferences(legacy, b.ManagerID, 1)
	if err != nil || len(src.MemberFiles) != 0 || src.Singleton == nil || *src.Singleton != config {
		t.Fatal("legacy singleton dependencies lost or noncanonical bytes rejected")
	}
	atLimit := append(bytes.Clone(legacy), bytes.Repeat([]byte(" "), maxMemberBytes-len(legacy))...)
	if _, err := ParseMemberConfig(atLimit, b.ManagerID); err != nil {
		t.Fatal("member at byte bound was rejected")
	}
	if _, err := ParseMemberConfig(append(atLimit, ' '), b.ManagerID); err == nil {
		t.Fatal("oversize member admitted")
	}

	config.SetupReceiptFile = filepath.Join(root, "absent-receipt.json")
	config.SetupPlanDigest, config.SetupRegistrationDigest = actionpermit.Digest([]byte("plan")), actionpermit.Digest([]byte("registration"))
	member, _ = json.Marshal(config)
	src, err = ParseSourceReferences(member, b.ManagerID, 1)
	if err != nil || src.Singleton == nil || *src.Singleton != config {
		t.Fatal("declared protected dependencies should not be opened")
	}
	if _, err := ParseSourceReferences(append([]byte(" "), member...), b.ManagerID, 1); err == nil {
		t.Fatal("noncanonical receipt-bound config accepted")
	}
	for _, impossible := range []string{string(filepath.Separator), missingKey + "\x00"} {
		bad := config
		bad.PrivateKeyFile = impossible
		body, _ := json.Marshal(bad)
		if _, err := ParseMemberConfig(body, b.ManagerID); err == nil {
			t.Fatal("impossible private key filename admitted")
		}
		bad = config
		bad.SetupReceiptFile = impossible
		body, _ = json.Marshal(bad)
		if _, err := ParseMemberConfig(body, b.ManagerID); err == nil {
			t.Fatal("impossible receipt filename admitted")
		}
	}
	reg := RegistryConfig{Version: RegistryVersion, Enabled: true, ManagerID: b.ManagerID, ConfigFiles: []string{path, filepath.Join(root, "second.json")}}
	raw, _ := json.Marshal(reg)
	src, err = ParseSourceReferences(raw, b.ManagerID, 2)
	if err != nil || src.Singleton != nil || len(src.MemberFiles) != 2 || src.MemberFiles[0] != path || src.MemberFiles[1] != reg.ConfigFiles[1] {
		t.Fatal("missing files must not prevent config-only registry inventory")
	}
	if _, err := ParseMemberConfig(raw, b.ManagerID); err == nil {
		t.Fatal("registry accepted as nested member")
	}
	if _, err := ParseMemberConfig(member, "manager_"+strings.Repeat("f", 32)); err == nil {
		t.Fatal("member accepted for a different manager")
	}
	for name, modify := range map[string]func(RegistryConfig) RegistryConfig{
		"unknown version": func(c RegistryConfig) RegistryConfig { c.Version += ".unknown"; return c },
		"wrong manager":   func(c RegistryConfig) RegistryConfig { c.ManagerID = "manager_" + strings.Repeat("f", 32); return c },
		"duplicate path":  func(c RegistryConfig) RegistryConfig { c.ConfigFiles = []string{path, path}; return c },
		"directory root":  func(c RegistryConfig) RegistryConfig { c.ConfigFiles = []string{string(filepath.Separator)}; return c },
		"nul path":        func(c RegistryConfig) RegistryConfig { c.ConfigFiles = []string{path + "\x00"}; return c },
		"relative path":   func(c RegistryConfig) RegistryConfig { c.ConfigFiles = []string{"relative"}; return c },
	} {
		t.Run(name, func(t *testing.T) {
			bad, _ := json.Marshal(modify(reg))
			if got, err := ParseSourceReferences(bad, b.ManagerID, 2); err == nil || got.Singleton != nil || got.MemberFiles != nil {
				t.Fatal("failed inventory leaked references or accepted input")
			}
		})
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":true,"enabled":true`), 1), bytes.Repeat([]byte(" "), maxRegistryBytes+1)} {
		if _, err := ParseSourceReferences(bad, b.ManagerID, 2); err == nil {
			t.Fatal("unbounded or noncanonical manifest admitted")
		}
	}
	if _, err := ParseSourceReferences(raw, b.ManagerID, 1); err == nil {
		t.Fatal("member limit ignored")
	}
}

func TestRegistrySnapshotStillRequiresReceipt(t *testing.T) {
	f, _, _ := finalSetupFixture(t)
	b := f.plan.Registration.Consent.Binding
	dir := t.TempDir()
	path := filepath.Join(dir, "member.json")
	regPath := filepath.Join(dir, "registry.json")
	c := Config{Version: ConfigVersion, Enabled: true, Binding: b, PrivateKeyFile: filepath.Join(dir, "absent.key"), SetupReceiptFile: filepath.Join(dir, "receipt.json"), SetupPlanDigest: actionpermit.Digest([]byte("plan")), SetupRegistrationDigest: actionpermit.Digest([]byte("registration"))}
	body, _ := json.Marshal(c)
	reg, _ := json.Marshal(RegistryConfig{RegistryVersion, true, b.ManagerID, []string{path}})
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regPath, reg, 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, regPath} {
		if _, err := registryConfigFilesSnapshot(file, b.ManagerID, 1); err == nil {
			t.Fatal("runtime snapshot accepted absent receipt")
		}
	}
	receipt, _ := json.Marshal(setupComplete{SetupPlanVersion, c.SetupPlanDigest, c.SetupRegistrationDigest, actionpermit.Digest(body)})
	if err := os.WriteFile(c.SetupReceiptFile, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, regPath} {
		s, err := registryConfigFilesSnapshot(file, b.ManagerID, 1)
		if err != nil || len(s.files) != 1 || s.files[0] != path || s.registered != (file == regPath) {
			t.Fatal("runtime snapshot with valid receipt rejected", err)
		}
	}
}
