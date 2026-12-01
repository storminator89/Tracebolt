//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"localrmm/internal/actionmanager"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/lanconfig"
	"localrmm/internal/operatorauth"
	"localrmm/internal/packagecontroller"
	"localrmm/internal/packageupdatestore"
)

func TestPackageAdmissionSeparatesLinuxServiceKeyBeforeOpeningState(t *testing.T) {
	ctx := t.Context()
	_, enrollment, path := guidedFixture(t, lanconfig.TLS)
	config := enrollment.StoreConfig()
	config.Binding.CollectionProfile = enrollmentcrypto.CollectionProfileComplete
	dir := filepath.Join(filepath.Dir(path), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := enrollmentstore.Create(filepath.Join(dir, "enrollment.sqlite"), config, enrollment.Issuer().IssuerDER())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeConfig := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, raw)
	}
	servicePub, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.InitializeServiceActions(ctx, servicePub); err != nil {
		t.Fatal(err)
	}
	servicePath := write("service.key", serviceKey)
	serviceCfg := actionmanager.Config{Version: actionmanager.ConfigVersion, Enabled: true,
		ManagerID: config.Binding.InstanceID, TransportProfile: actionmanager.Profile(lanconfig.TLS), PrivateKeyFile: servicePath}
	service, err := actionmanager.Load(ctx, store, writeConfig("service.json", serviceCfg), func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)

	// A missing database distinguishes a key-policy denial from a later store
	// failure. No package job or live device is needed for either case.
	pkg := packagecontroller.Config{Version: packagecontroller.ConfigVersion, Enabled: true, ManagerID: config.Binding.InstanceID,
		EndpointID: "agent_" + strings.Repeat("1", 32), IncarnationDigest: "sha256:" + strings.Repeat("2", 64),
		RootPolicyDigest: "sha256:" + strings.Repeat("3", 64), TransportProfile: serviceCfg.TransportProfile,
		PrivateKeyFile: servicePath, StateFile: filepath.Join(dir, "packages.sqlite"), LocalScopeAcknowledged: true}
	pkgPath := writeConfig("package.json", pkg)
	controllers := managerActions{actions: service}
	device := func(context.Context, string, string, time.Time) error { return nil }
	actor := func(string, operatorauth.Capability) bool { return false }
	load := func() (*packagecontroller.Manager, error) {
		return packagecontroller.Load(ctx, pkgPath, device, actor, controllers.packageForbiddenKeys()...)
	}
	check := func(want error) {
		t.Helper()
		m, err := load()
		if !errors.Is(err, want) {
			_ = m.Close()
			t.Fatalf("load error = %v; want %v", err, want)
		}
	}
	check(packagecontroller.ErrConfiguration)

	// Retain the service signer and switch only the package key.
	packagePub, packageKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkg.PrivateKeyFile = write("package.key", packageKey)
	writeConfig("package.json", pkg)
	check(packageupdatestore.ErrStorage)

	// The same separated configuration starts normally with provisioned state.
	state, err := packageupdatestore.CreateNative(ctx, pkg.StateFile, pkg.Binding(), packagePub, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err = state.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
}
