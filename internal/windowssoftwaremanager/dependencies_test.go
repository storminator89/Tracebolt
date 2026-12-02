package windowssoftwaremanager

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"localrmm/internal/actionpermit"
	"localrmm/internal/windowsupdatemanager"
)

func dependencyBytes(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPreparedMSIDependencyInventory(t *testing.T) {
	f, _, _ := finalSetupFixture(t)
	b := f.plan.Registration.Consent.Binding
	dir := t.TempDir()
	c := Config{Version: ConfigVersion, Enabled: true, Binding: b, PrivateKeyFile: filepath.Join(dir, "absent.key")}
	first := filepath.Join(dir, "absent1.json")
	fleet := RegistryConfig{RegistryVersion, true, b.ManagerID, []string{first, filepath.Join(dir, "absent2.json")}}
	raw := dependencyBytes(t, c)
	// Receipt-free inputs retain their historically valid noncanonical bytes.
	raw = append(raw, bytes.Repeat([]byte(" "), maxMemberBytes-len(raw))...)
	got, err := ParseSourceReferences(raw, b.ManagerID, 1)
	if err != nil || got.Singleton == nil || *got.Singleton != c || got.MemberFiles != nil {
		t.Fatalf("legacy singleton dependencies: %v", err)
	}
	if _, err := ParseMemberConfig(append(raw, ' '), b.ManagerID); err != ErrConfiguration {
		t.Fatal("oversized member accepted")
	}

	c.SetupReceiptFile = filepath.Join(dir, "absent-receipt.json")
	c.SetupPlanDigest, c.SetupRegistrationDigest = actionpermit.Digest([]byte("plan")), actionpermit.Digest([]byte("registration"))
	raw, registry := dependencyBytes(t, c), dependencyBytes(t, fleet)
	got, err = ParseSourceReferences(registry, b.ManagerID, 2)
	if err != nil || got.Singleton != nil || !slices.Equal(got.MemberFiles, fleet.ConfigFiles) {
		t.Fatalf("ordered fleet references: %v", err)
	}
	if got, err := ParseMemberConfig(raw, b.ManagerID); err != nil || got != c {
		t.Fatalf("member descriptors should not open key or receipt: %v", err)
	}
	if _, err := ParseMemberConfig(registry, b.ManagerID); err != ErrConfiguration {
		t.Fatal("nested registry accepted as member")
	}
	conflict := c
	conflict.SetupReceiptFile = conflict.PrivateKeyFile
	crossPurpose := bytes.Replace(raw, []byte(ConfigVersion), []byte(windowsupdatemanager.ConfigVersion), 1)
	wrongManager := "manager_" + strings.Repeat("f", 32)
	for _, tc := range []struct {
		name, manager string
		limit         int
		raw           []byte
	}{
		{"wrong singleton owner", wrongManager, 2, raw},
		{"wrong registry owner", wrongManager, 2, registry},
		{"key also declared as receipt", b.ManagerID, 2, dependencyBytes(t, conflict)},
		{"wrong purpose", b.ManagerID, 2, crossPurpose},
		{"bounded count", b.ManagerID, 1, registry},
		{"invalid bound", b.ManagerID, 0, raw},
		{"noncanonical receipt-bound config", b.ManagerID, 2, append(bytes.Clone(raw), '\n')},
		{"noncanonical registry", b.ManagerID, 2, append(bytes.Clone(registry), '\n')},
		{"oversized registry", b.ManagerID, 2, bytes.Repeat([]byte(" "), maxRegistryBytes+1)},
		{"duplicate member path", b.ManagerID, 2, dependencyBytes(t, RegistryConfig{RegistryVersion, true, b.ManagerID, []string{first, first}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSourceReferences(tc.raw, tc.manager, tc.limit)
			if err != ErrConfiguration || got.Singleton != nil || got.MemberFiles != nil {
				t.Fatal("failed admission must return no dependencies")
			}
		})
	}
	for _, bad := range []string{"relative", string(filepath.Separator), first + "\x00"} {
		withKey, withReceipt := c, c
		withKey.PrivateKeyFile, withReceipt.SetupReceiptFile = bad, bad
		for _, raw := range [][]byte{dependencyBytes(t, withKey), dependencyBytes(t, withReceipt), dependencyBytes(t, RegistryConfig{RegistryVersion, true, b.ManagerID, []string{bad}})} {
			if _, err := ParseSourceReferences(raw, b.ManagerID, 1); err != ErrConfiguration {
				t.Fatal("impossible dependency path admitted")
			}
		}
	}
}

func TestPreparedMSIRuntimeSnapshotRequiresBoundReceipt(t *testing.T) {
	f, _, _ := finalSetupFixture(t)
	b := f.plan.Registration.Consent.Binding
	dir := t.TempDir()
	memberPath, regPath := filepath.Join(dir, "member.json"), filepath.Join(dir, "registry.json")
	c := Config{Version: ConfigVersion, Enabled: true, Binding: b, PrivateKeyFile: filepath.Join(dir, "missing.key"),
		SetupReceiptFile: filepath.Join(dir, "receipt.json"), SetupPlanDigest: actionpermit.Digest([]byte("plan")), SetupRegistrationDigest: actionpermit.Digest([]byte("registration"))}
	member := dependencyBytes(t, c)
	registry := dependencyBytes(t, RegistryConfig{RegistryVersion, true, b.ManagerID, []string{memberPath}})
	for path, data := range map[string][]byte{memberPath: member, regPath: registry} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	receipt := setupComplete{SetupPlanVersion, c.SetupPlanDigest, c.SetupRegistrationDigest, actionpermit.Digest([]byte("other config"))}
	for _, state := range []string{"missing", "wrong config", "bound"} {
		if state == "bound" {
			receipt.ConfigurationDigest = actionpermit.Digest(member)
		}
		if state != "missing" {
			if err := os.WriteFile(c.SetupReceiptFile, dependencyBytes(t, receipt), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for _, path := range []string{memberPath, regPath} {
			got, err := registryConfigFilesSnapshot(path, b.ManagerID, 1)
			if state != "bound" {
				if err != ErrConfiguration {
					t.Fatalf("%s receipt accepted: %s", state, path)
				}
				continue
			}
			if err != nil || !slices.Equal(got.files, []string{memberPath}) || got.registered != (path == regPath) {
				t.Fatalf("bound snapshot: %v", err)
			}
		}
	}
}
