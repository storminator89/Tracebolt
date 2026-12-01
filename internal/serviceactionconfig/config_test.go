package serviceactionconfig

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"localrmm/internal/actionhelper"
	"localrmm/internal/lanconfig"
)

func TestParseServiceActionReferences(t *testing.T) {
	id := "manager_" + strings.Repeat("1", 32)
	// Intentionally never create the referenced key. These bytes cannot open an
	// action manager or ledger, even when accepted by the inventory parser.
	path := filepath.Join(t.TempDir(), "not-provisioned", "command.key")
	for _, version := range []string{LinuxVersion, WindowsVersion} {
		for _, profile := range []string{lanconfig.TLS, lanconfig.HTTPTest} {
			config := Config{Version: version, ManagerID: id, Enabled: true, TransportProfile: Profile(profile),
				HTTPTestAcknowledged: profile == lanconfig.HTTPTest, PrivateKeyFile: path}
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := Parse(raw, version, id, profile)
			if err != nil || parsed != config {
				t.Fatal("valid independent inventory binding rejected")
			}
			otherVersion := LinuxVersion
			if version == LinuxVersion {
				otherVersion = WindowsVersion
			}
			for _, bad := range []struct{ v, id, profile string }{
				{otherVersion, id, profile}, {"unknown", id, profile},
				{version, "manager_" + strings.Repeat("2", 32), profile}, {version, id, ""},
			} {
				if cfg, err := Parse(raw, bad.v, bad.id, bad.profile); err != ErrConfiguration || cfg != (Config{}) {
					t.Fatal("returned a reference on invalid binding")
				}
			}
		}
	}
}

func TestParseServiceActionReferenceBounds(t *testing.T) {
	id := "manager_" + strings.Repeat("1", 32)
	path := filepath.Join(t.TempDir(), "not-provisioned")
	c := Config{Version: LinuxVersion, ManagerID: id, Enabled: true, TransportProfile: actionhelper.ProductionTLS, PrivateKeyFile: path}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// Preserve legacy v1 TLS objects with the default false boolean omitted.
	legacy := bytes.Replace(raw, []byte(`"httpTestAcknowledged":false,`), nil, 1)
	if parsed, err := Parse(legacy, LinuxVersion, id, lanconfig.TLS); err != nil || parsed != c {
		t.Fatal("legacy TLS reference rejected")
	}
	atLimit := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), MaxBytes-len(raw))...)
	if _, err := Parse(atLimit, LinuxVersion, id, lanconfig.TLS); err != nil {
		t.Fatal("exact bounded input rejected")
	}
	reject := func(raw []byte, profile string) {
		t.Helper()
		if got, err := Parse(raw, LinuxVersion, id, profile); err != ErrConfiguration || got != (Config{}) {
			t.Fatal("expected a fixed redacted error and no references")
		}
	}
	for _, body := range [][]byte{
		nil, append(atLimit, ' '), append(bytes.Clone(raw), []byte("{}")...),
		bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":false`), 1),
		bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":true,"enabled":true`), 1),
		bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"Enabled":true`), 1),
		bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":true,"unexpected":true`), 1),
		bytes.Replace(raw, []byte(`"httpTestAcknowledged":false`), []byte(`"httpTestAcknowledged":null`), 1),
		bytes.Replace(raw, []byte(`"httpTestAcknowledged":false`), []byte(`"httpTestAcknowledged":true`), 1),
	} {
		reject(body, lanconfig.TLS)
	}
	reject(raw, lanconfig.HTTPTest)
	rawHTTP := bytes.Replace(legacy, []byte(actionhelper.ProductionTLS), []byte(actionhelper.DisposableHTTPTest), 1)
	reject(rawHTTP, lanconfig.HTTPTest)
	for _, bad := range []string{"", "relative", filepath.VolumeName(path) + string(filepath.Separator), path + "/../alternate", path + "\x00"} {
		c.PrivateKeyFile = bad
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		reject(raw, lanconfig.TLS)
	}
}
