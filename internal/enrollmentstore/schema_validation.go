package enrollmentstore

import (
	"context"
	"database/sql"

	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/inventoryledger"
)

const schemaVersion = 1
const stateSchema = `CREATE TABLE enrollment_state(id INTEGER PRIMARY KEY CHECK(id=1), ledger BLOB NOT NULL CHECK(length(ledger)>0 AND length(ledger)<=16644096)) STRICT`
const credentialSchema = `CREATE TABLE enrollment_credentials(invitation_id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL CHECK(length(body)>0 AND length(body)<=131072)) STRICT`

// Each validation builds its own catalog on the caller's connection. An optional
// extension may contribute its exact declarations, never a wildcard or a grant.
type schemaCatalog map[string]inventoryledger.SchemaObject

func (expected schemaCatalog) add(objects ...inventoryledger.SchemaObject) {
	for _, obj := range objects {
		expected[obj.Name] = obj
	}
}

func (expected schemaCatalog) addTable(name, declaration string) {
	expected[name] = inventoryledger.SchemaObject{Type: "table", Name: name, SQL: declaration}
}

func validateSchema(ctx context.Context, conn *sql.Conn, profile string) error {
	var version int
	if conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil || version != storeSchemaVersion(profile) {
		return ErrStorage
	}
	expected := schemaCatalog{}
	expected.addTable("enrollment_state", stateSchema)
	expected.addTable("enrollment_credentials", credentialSchema)
	if profile == enrollmentcrypto.CollectionProfileMacOSInventory {
		expected.add(macOSInventorySchemaObjects()...)
	}
	if err := expected.addWindowsSchema(ctx, conn, profile); err != nil {
		return err
	}
	history, err := resourceHistoryPresent(ctx, conn)
	if err != nil {
		return err
	}
	if history {
		expected.add(resourceHistoryObjects()...)
	}
	if enrollmentcrypto.ManagedCollectionProfile(profile) {
		expected.addTable("enrollment_operational", operationalSchema)
	}
	if completeProfile(profile) {
		if err := expected.addCompleteSchema(ctx, conn); err != nil {
			return err
		}
	}
	return expected.match(ctx, conn)
}

func (expected schemaCatalog) addWindowsSchema(ctx context.Context, conn *sql.Conn, profile string) error {
	// Probe even on non-Windows profiles: unexpected Windows tables must fail
	// validation instead of being ignored.
	windows := profile == enrollmentcrypto.CollectionProfileWindowsInventory
	for _, group := range [...]struct {
		present func(context.Context, *sql.Conn) (bool, error)
		objects func() []inventoryledger.SchemaObject
	}{
		{windowsActionSchemaPresent, windowsActionSchemaObjects},
		{windowsUpdateJobSchemaPresent, windowsUpdateJobSchemaObjects},
		{windowsSoftwareJobSchemaPresent, windowsSoftwareJobSchemaObjects},
	} {
		present, err := group.present(ctx, conn)
		if err != nil {
			return err
		}
		if present {
			if !windows {
				return ErrStorage
			}
			expected.add(group.objects()...)
		}
	}

	if err := expected.addManagedMSISchema(ctx, conn, windows); err != nil {
		return err
	}
	retained, err := windowsContextRetentionPresent(ctx, conn)
	if err != nil {
		return err
	}
	if retained {
		if !windows {
			return ErrStorage
		}
		expected.add(windowsContextRetentionObject())
	}

	// These probes also validate the profile and each extension's own metadata.
	for _, group := range [...]struct {
		present func(context.Context, *sql.Conn, string) (bool, error)
		objects func() []inventoryledger.SchemaObject
	}{
		{windowsEventSchemaPresent, windowsEventObjects},
		{windowsHistorySchemaPresent, windowsHistoryObjects},
		{windowsFullServicesSchemaPresent, windowsFullServicesSchemaObjects},
		{windowsFullSoftwareSchemaPresent, windowsFullSoftwareSchemaObjects},
		{windowsUserSoftwareSchemaPresent, windowsUserSoftwareSchemaObjects},
		{windowsFullProcessesSchemaPresent, windowsFullProcessesSchemaObjects},
		{windowsNetworkContextSchemaPresent, windowsNetworkContextSchemaObjects},
	} {
		present, err := group.present(ctx, conn, profile)
		if err != nil {
			return err
		}
		if present {
			expected.add(group.objects()...)
		}
	}
	return nil
}

// Keep the dependency chain explicit: worklists require a fleet artifact,
// which itself requires the Windows managed-MSI schema.
func (expected schemaCatalog) addManagedMSISchema(ctx context.Context, conn *sql.Conn, windows bool) error {
	managed, err := windowsManagedMSISchemaPresent(ctx, conn)
	if err != nil {
		return err
	}
	if managed {
		if !windows {
			return ErrStorage
		}
		expected.add(windowsManagedMSISchemaObjects()...)
	}
	fleet, err := windowsManagedMSIFleetArtifactPresent(ctx, conn)
	if err != nil || fleet && !managed {
		return ErrStorage
	}
	if fleet {
		expected.addTable("enrollment_windows_msi_fleet_artifact", windowsManagedMSIFleetArtifactSchema)
	}
	worklists, err := windowsMSIWorklistsPresent(ctx, conn)
	if err != nil || worklists && !fleet {
		return ErrStorage
	}
	if worklists {
		expected.add(windowsMSIWorklistsObject())
	}
	return nil
}

func (expected schemaCatalog) addCompleteSchema(ctx context.Context, conn *sql.Conn) error {
	expected.addTable("enrollment_inventory_meta", inventoryMetaSchema)
	expected.addTable("enrollment_inventory_authority", inventoryAuthoritySchema)
	expected.addTable("enrollment_inventory_generations", inventoryGenerationsSchema)
	overview, err := overviewSchemaPresent(ctx, conn)
	if err != nil {
		return err
	}
	if overview {
		expected.add(overviewSchemaObjects()...)
	}
	updates, err := completeUpdatesSchemaPresent(ctx, conn)
	if err != nil {
		return err
	}
	if updates {
		expected.add(completeUpdatesSchemaObjects()...)
	}
	actions, err := serviceActionSchemaPresent(ctx, conn)
	if err != nil {
		return err
	}
	if actions {
		objects, err := existingServiceActionSchemaObjects(ctx, conn)
		if err != nil {
			return err
		}
		expected.add(objects...)
	}
	expected.add(systemSchemaObjects()...)
	expected.add(inventoryledger.SchemaObjects()...)
	return nil
}

// Match type, name, original SQL and the total count: nothing extra or missing.
func (expected schemaCatalog) match(ctx context.Context, conn *sql.Conn) error {
	rows, e := conn.QueryContext(ctx, "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name")
	if e != nil {
		return ErrStorage
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var kind, name, definition string
		if rows.Scan(&kind, &name, &definition) != nil {
			return ErrStorage
		}
		obj, ok := expected[name]
		if !ok || kind != obj.Type || definition != obj.SQL {
			return ErrStorage
		}
		count++
	}
	if rows.Err() != nil || count != len(expected) {
		return ErrStorage
	}
	return nil
}

func storeSchemaVersion(profile string) int {
	if completeProfile(profile) {
		return 3
	}
	if enrollmentcrypto.ManagedCollectionProfile(profile) {
		return 2
	}
	return schemaVersion
}
