//go:build linux

package windowsactionmanager

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"localrmm/internal/lanconfig"
	"localrmm/internal/serviceactionconfig"
)

func TestInspectStillRequiresProtectedSeparateKeyAfterParsing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.json")
	c := Config{
		Version: ConfigVersion, Enabled: true, ManagerID: "manager_" + strings.Repeat("3", 32),
		TransportProfile: Profile(lanconfig.TLS), PrivateKeyFile: filepath.Join(dir, "fixture.key"),
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := serviceactionconfig.Parse(raw, ConfigVersion, c.ManagerID, lanconfig.TLS); err != nil {
		t.Fatal("offline parsing should not need a provisioned key")
	}
	reject := func(forbidden ...ed25519.PublicKey) {
		t.Helper()
		got, pub, err := InspectConfiguration(path, c.ManagerID, lanconfig.TLS, forbidden...)
		if err != ErrConfiguration || got != (Config{}) || pub != nil {
			t.Fatal("unverified material accepted")
		}
	}
	reject()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if err = os.WriteFile(c.PrivateKeyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	reject(pub)
	got, pin, err := InspectConfiguration(path, c.ManagerID, lanconfig.TLS)
	if err != nil || got != c || !bytes.Equal(pin, pub) {
		t.Fatal("valid isolated material not recognized")
	}
}
