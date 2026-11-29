package windowsfullsoftwareledger

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"localrmm/internal/windowsfullsoftware"

	_ "modernc.org/sqlite"
)

func TestRegistrationSearchRetainsNamelessRowsAndBindsMatching(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := Initialize(ctx, tx); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 10, 11, 6, 0, 0, 0, time.UTC)
	device := "agent_" + strings.Repeat("d", 32)
	consent := windowsfullsoftware.Consent{
		SchemaVersion: windowsfullsoftware.ConsentVersion,
		Scope:         windowsfullsoftware.Scope,
		SenderBinding: strings.Repeat("e", 64),
		GrantID:       strings.Repeat("f", 32),
		Revision:      1,
		Enabled:       true,
		ChangedAt:     now,
	}
	var record Record
	apply := func(message windowsfullsoftware.Message) {
		t.Helper()
		raw, err := windowsfullsoftware.EncodeMessage(message)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Apply(ctx, tx, message, raw, &record, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	apply(windowsfullsoftware.Message{SchemaVersion: windowsfullsoftware.MessageVersion, Operation: "scope", DeviceID: device, Consent: consent})
	firstID := strings.Repeat("a", 64)
	secondID := strings.Repeat("a", 63) + "b"
	name := "Fixture software"
	rows := []windowsfullsoftware.Row{
		{RegistrationID: firstID, RegistryView: "64", NameQuality: "unavailable", VersionQuality: "unavailable", PublisherQuality: "unavailable"},
		{RegistrationID: secondID, RegistryView: "64", Name: &name, NameQuality: "observed", VersionQuality: "unavailable", PublisherQuality: "unavailable"},
	}
	chunks, err := windowsfullsoftware.Build(device, consent, 1, windowsfullsoftware.Capture{StartedAt: now, FinishedAt: now, Complete: true, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range chunks {
		apply(message)
	}

	query := windowsfullsoftware.Query{Search: "ID:" + strings.ToUpper(firstID), Sort: "name-asc", Limit: 1}
	read := func(q windowsfullsoftware.Query) (windowsfullsoftware.Page, error) {
		return Page(ctx, tx, device, record, q, now, now.Add(time.Hour), "fixture-session", now.Add(time.Hour))
	}
	page, err := read(query)
	if err != nil || page.MatchingCount != 1 || len(page.Rows) != 1 || page.Rows[0].RegistrationID != firstID || page.Rows[0].Name != nil {
		t.Fatal("exact ID failed to find the nameless registration", err)
	}

	query.Search = "id:" + firstID[:12]
	page, err = read(query)
	if err != nil || page.MatchingCount != 2 || len(page.Rows) != 1 || page.NextCursor == "" {
		t.Fatal("prefix did not count both matching registrations", err)
	}
	query.Cursor = page.NextCursor
	next, err := read(query)
	if err != nil || next.MatchingCount != 2 || next.Offset != 1 || len(next.Rows) != 1 || next.Rows[0].RegistrationID == page.Rows[0].RegistrationID {
		t.Fatal("prefix cursor did not preserve the match", err)
	}

	key, err := cursorKey(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	original, err := decodeCursor(query.Cursor, key)
	if err != nil || original.Version != 2 {
		t.Fatal("prefix cursor did not bind the matching rule", err)
	}
	original.Version = 1
	query.Cursor = signCursor(original, key)
	if _, err := read(query); !errors.Is(err, windowsfullsoftware.ErrConflict) {
		t.Fatal("prefix search accepted a literal-search cursor", err)
	}
	query.Search, query.Cursor = "Fixture", ""
	if page, err := read(query); err != nil || page.MatchingCount != 1 || len(page.Rows) != 1 || page.Rows[0].RegistrationID != secondID {
		t.Fatal("literal search changed", err)
	}
}
