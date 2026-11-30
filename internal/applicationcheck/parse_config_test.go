package applicationcheck

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestParseConfigExternalSchemasWithoutIO(t *testing.T) {
	const origin = "https://manager.example.test:8443"
	for _, tc := range []struct {
		name    string
		payload map[string]any
		enabled bool
	}{
		{"disabled-v1", map[string]any{"schemaVersion": ConfigSchemaVersion, "enabled": false}, false},
		{"disabled-v2", map[string]any{"schemaVersion": ConfigSchemaVersionV2, "enabled": false}, false},
		{"v1-http", configFixture(), true},
		{"v2-dns", dnsTCPConfigFixture(kindDNS), true},
		{"v2-tcp", dnsTCPConfigFixture(kindTCP), true},
		{"v2-http", dnsTCPConfigFixture(kindHTTP), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			c, err := ParseConfig(raw, "", origin, "tls")
			if err != nil || c.UsesManagedSettings() || c.Enabled() != tc.enabled || c.schema != tc.payload["schemaVersion"] {
				t.Fatal("wrong external configuration mode or schema")
			}
			// Load clears its source bytes; the parsed result must own its data.
			clear(raw)
			if tc.enabled && (len(c.targets) != 1 || len(c.targets[0].AllowedAddresses) != 1 || c.targets[0].AllowedAddresses[0] != "8.8.8.8") {
				t.Fatal("target snapshot depends on input buffer")
			}
		})
	}
}

func TestParseConfigBoundsBindingAndOmission(t *testing.T) {
	disabled := []byte(`{"schemaVersion":"tracebolt.application-checks-config.v2","enabled":false}`)
	padded := append(bytes.Repeat([]byte{' '}, MaxConfigBytes-len(disabled)), disabled...)
	if c, err := ParseConfig(padded, "", "", ""); err != nil || c.Enabled() || c.UsesManagedSettings() {
		t.Fatal("maximum-size disabled configuration not kept external")
	}
	raw, err := json.Marshal(configFixture())
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, append(padded, ' '), append(bytes.Clone(disabled), []byte("{}")...), raw} {
		if _, err := ParseConfig(invalid, "wrong-manager", "https://manager.example.test:8443", "tls"); err != ErrConfiguration {
			t.Fatal("invalid bytes or wrong binding must fail; never fall back to omission")
		}
	}
	if c, err := Load("", "", "", ""); err != nil || c.Enabled() || !c.UsesManagedSettings() {
		t.Fatal("omitted path must select managed settings")
	}
}

func TestProtectedLoadMatchesParseConfig(t *testing.T) {
	for _, f := range []map[string]any{dnsTCPConfigFixture(kindTCP), {"schemaVersion": ConfigSchemaVersionV2, "enabled": false}} {
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		want, err := ParseConfig(raw, "", "https://manager.example.test:8443", "tls")
		if err != nil {
			t.Fatal(err)
		}
		got, err := Load(writeConfig(t, raw), "", "https://manager.example.test:8443", "tls")
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatal("runtime load and offline config disagree")
		}
	}
}
