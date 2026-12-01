// Package store persists local demo state with SQLite transactions.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"localrmm/internal/model"
	"localrmm/internal/sqlitefile"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ErrNotFound = errors.New("not found")
var ErrLimit = errors.New("note limit reached")

type Store struct {
	db                         *sql.DB
	linuxProcessWatchBlocked   atomic.Bool
	linuxMountWatchBlocked     atomic.Bool
	linuxMountWatchStarted     sync.Map
	applicationIncidentBlocked atomic.Bool
	applicationIncidentActive  atomic.Bool
	applicationIncidentLoaded  atomic.Bool
}

func Open(path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return nil, err
	}
	if _, err = sqlitefile.PrepareMain(absolute); err != nil {
		return nil, err
	}
	// Do not repair a file we could not open read/write to begin with, or
	// recreate one that disappeared since preparation.
	f, err := os.OpenFile(absolute, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	// SQLite expects URI path separators even on Windows. A drive-letter path
	// also needs a leading slash so net/url cannot encode it as a URI authority.
	uriPath := filepath.ToSlash(absolute)
	if filepath.VolumeName(absolute) != "" && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	// These settings belong to the connection, not the database file. Apply
	// them to replacement connections too, even with a single-slot pool.
	u := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=rw&_busy_timeout=5000&_foreign_keys=on&_synchronous=FULL"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	fail := func(e error) (*Store, error) { db.Close(); return nil, e }
	// WAL is persistent database state and only needs to be selected at startup.
	if _, err = db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		return fail(err)
	}
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fail(err)
	}
	if version > 2 {
		return fail(fmt.Errorf("unsupported database schema version %d", version))
	}
	if version == 2 {
		var schedules int
		if err = db.QueryRow(`SELECT count(*) FROM windows_maintenance_schedules`).Scan(&schedules); err != nil || schedules == 0 {
			return fail(fmt.Errorf("scheduled maintenance compatibility state is missing"))
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	for _, q := range []string{`CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, body TEXT NOT NULL CHECK(json_valid(body)))`, `CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, body TEXT NOT NULL CHECK(json_valid(body)))`, healthSchema, applicationIncidentSchema, linuxProcessWatchSchema, linuxMountWatchSchema, alarmSchema, proactiveAISchema, journalAISchema, windowsContactSchema, windowsCapacitySchema, windowsResourceSchema, windowsServiceSchema, windowsProcessWatchSchema, windowsIncidentAcknowledgementsSchema, windowsCompleteIncidentAcknowledgementsSchema, windowsMaintenanceSchema, windowsMaintenanceScheduleSchema, windowsNotificationSchema, windowsCompleteNotificationSchema, fleetGroupsSchema, customersSchema, customerWindowsAssignmentsSchema, fleetMonitoringSchema, fleetMonitoringAssignmentsSchema} {
		if _, err = tx.Exec(q); err != nil {
			return fail(err)
		}
	}
	if version == 0 {
		if _, err = tx.Exec(`PRAGMA user_version=1`); err != nil {
			return fail(err)
		}
	}
	if err = initJournalAI(tx); err != nil {
		return fail(err)
	}
	// A committed attempt is never replayed after restart. No provider settings
	// or runtime approval are restored from this local claim ledger.
	if _, err = tx.Exec(`UPDATE health_analyses SET status='interrupted',finished=max(created,?) WHERE status='running'`, time.Now().UTC().UnixMilli()); err != nil {
		return fail(err)
	}
	if err = pruneHealthAnalyses(context.Background(), tx, time.Now().UTC()); err != nil {
		return fail(err)
	}
	if err = tx.Commit(); err != nil {
		return fail(err)
	}
	return &Store{db: db}, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Seed(devices []model.Device, cases []model.Case) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range devices {
		b, e := json.Marshal(d)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT OR IGNORE INTO devices(id,body) VALUES(?,?)", d.ID, string(b)); e != nil {
			return e
		}
	}
	for _, c := range cases {
		b, e := json.Marshal(c)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT OR IGNORE INTO cases(id,body) VALUES(?,?)", c.ID, string(b)); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (s *Store) Devices(ctx context.Context) ([]model.Device, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT body FROM devices ORDER BY rowid LIMIT 1000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Device{}
	for rows.Next() {
		var b string
		var d model.Device
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(b), &d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Store) Cases(ctx context.Context) ([]model.Case, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT body FROM cases ORDER BY rowid LIMIT 1000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Case{}
	for rows.Next() {
		var b string
		var c model.Case
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(b), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) Case(id string) (model.Case, error) {
	var c model.Case
	var b string
	err := s.db.QueryRow("SELECT body FROM cases WHERE id=?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	err = json.Unmarshal([]byte(b), &c)
	return c, err
}
func (s *Store) Mutate(id, kind, value string) (model.Case, error) {
	var c model.Case
	if kind != "note" && kind != "status" {
		return c, errors.New("invalid mutation")
	}
	if kind == "status" && value != "open" && value != "investigating" && value != "resolved" {
		return c, errors.New("invalid status")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	var b string
	if err = tx.QueryRow("SELECT body FROM cases WHERE id=?", id).Scan(&b); errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	} else if err != nil {
		return c, err
	}
	if err = json.Unmarshal([]byte(b), &c); err != nil {
		return c, err
	}
	if kind == "status" && c.Status == value {
		return c, nil
	}
	if len(c.Timeline) >= 500 {
		return c, ErrLimit
	}
	now := time.Now().UTC()
	raw := make([]byte, 12)
	if _, err = rand.Read(raw); err != nil {
		return c, err
	}
	eid := hex.EncodeToString(raw)
	event := model.Activity{ID: eid, Time: now, CaseID: id, DeviceID: c.DeviceID}
	if kind == "note" {
		if len(c.Notes) >= 100 {
			return c, ErrLimit
		}
		c.Notes = append(c.Notes, model.Note{ID: eid, Text: value, CreatedAt: now, Author: "Local operator"})
		event.Type = "note"
		event.Title = "Operator note added"
		event.Detail = "Local case note saved. No endpoint action was executed."
	} else {
		c.Status = value
		event.Type = "status"
		event.Title = "Case marked " + value
		event.Detail = "Operator workflow state changed. This does not assert that endpoint health changed."
	}
	c.Timeline = append(c.Timeline, event)
	c.UpdatedAt = now
	body, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	if _, err = tx.Exec("UPDATE cases SET body=? WHERE id=?", string(body), id); err != nil {
		return c, err
	}
	if err = tx.Commit(); err != nil {
		return c, err
	}
	return c, nil
}
