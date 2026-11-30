package enrollmentstore

import (
	"database/sql"
	"slices"
	"testing"

	"localrmm/internal/enrollmentcrypto"
)

// Exercise the catalog through the same entry point as open/preflight, but on
// an empty in-memory database: no enrollment identity or live grant is needed.
func TestSchemaValidationProfileAndOptionalTables(t *testing.T) {
	const basic = enrollmentcrypto.CollectionProfile
	const windows = enrollmentcrypto.CollectionProfileWindowsInventory
	managed := []string{windowsManagedMSIMetaSchema, windowsManagedMSIRecordsSchema}
	fullMSI := slices.Concat(managed, []string{windowsManagedMSIFleetArtifactSchema, windowsMSIWorklistsSchema})
	for _, tc := range []struct {
		name, profile string
		extra         []string
		want          error
	}{
		{"base", basic, nil, nil},
		{"windows base", windows, nil, nil},
		{"complete action group", windows, []string{windowsActionMetaSchema, windowsActionRecordsSchema}, nil},
		{"actions require Windows profile", basic, []string{windowsActionMetaSchema, windowsActionRecordsSchema}, ErrStorage},
		{"incomplete action group", windows, []string{windowsActionMetaSchema}, ErrStorage},
		{"managed MSI alone", windows, managed, nil},
		{"fleet requires managed MSI", windows, []string{windowsManagedMSIFleetArtifactSchema}, ErrStorage},
		{"worklists require fleet", windows, slices.Concat(managed, []string{windowsMSIWorklistsSchema}), ErrStorage},
		{"full MSI chain", windows, fullMSI, nil},
		{"full MSI chain still requires Windows", basic, fullMSI, ErrStorage},
		{"unrecognized object", windows, []string{"CREATE TABLE fixture_extra(id INTEGER)"}, ErrStorage},
		{"declaration differs", windows, []string{"CREATE TABLE enrollment_windows_action_meta(id INTEGER)", windowsActionRecordsSchema}, ErrStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			ctx := t.Context()
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, stmt := range append([]string{stateSchema, credentialSchema, "PRAGMA user_version=1"}, tc.extra...) {
				if _, err := conn.ExecContext(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
			// The production matcher must be usable from read-only preflight.
			if _, err := conn.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
				t.Fatal(err)
			}
			if err := validateSchema(ctx, conn, tc.profile); err != tc.want {
				t.Fatalf("validateSchema() = %v, want %v", err, tc.want)
			}
		})
	}
}
