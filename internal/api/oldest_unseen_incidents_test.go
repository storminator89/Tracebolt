package api

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"localrmm/internal/health"
	"localrmm/internal/store"
	"localrmm/internal/windowscapacity"
)

func TestOldestUnseenLinuxIncidentsFiltersBeforePaging(t *testing.T) {
	o, source := investigationsFixture(t)
	_, _ = o.login(t)
	ctx := context.Background()
	source.inputs = nil
	for index := 1; index <= 20; index++ {
		id := investigationDevice(index)
		source.inputs = append(source.inputs, health.Input{DeviceID: id, Authorized: true})
		_, err := o.app.store.UpdateHealth(ctx, id, func(s *health.State) error {
			now := source.now
			if err := s.SetServices([]string{"sample.service"}, now); err != nil {
				return err
			}
			for i, check := range s.Checks {
				at := now.Add(-time.Duration(21-index) * time.Minute)
				s.NextID++
				incident := health.Incident{ID: fmt.Sprintf("health_%016x", s.NextID), Key: check.Key, Kind: check.Kind, Target: check.Target, OpenedAt: at, LastObservedAt: at}
				if index == 1 && i == 0 {
					incident.ResolvedAt, incident.ClosedReason = &at, "recovered"
				}
				if index == 1 && i == 1 {
					incident.AcknowledgedAt = &at
				}
				s.Incidents = append(s.Incidents, incident)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := o.app.store.HealthStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy, legacyView := o.call(t, "GET", "/api/investigations?scope=open", nil, "", nil)
	r, view := o.call(t, "GET", "/api/investigations?scope=open&sort=oldest-unseen", nil, "", nil)
	if legacy.StatusCode != 200 || r.StatusCode != 200 || legacyView["total"] != float64(59) || view["total"] != float64(58) || !reflect.DeepEqual(view["counts"], legacyView["counts"]) {
		t.Fatal(legacy.StatusCode, r.StatusCode, legacyView["total"], view["total"])
	}
	rows := view["items"].([]any)
	oldest := rows[0].(map[string]any)
	incident := oldest["incident"].(map[string]any)
	if len(rows) != 50 || oldest["deviceId"] != investigationDevice(1) || incident["target"] != "sample.service" || incident["acknowledgedAt"] != nil || incident["resolvedAt"] != nil || legacyView["items"].([]any)[0].(map[string]any)["deviceId"] != investigationDevice(20) {
		t.Fatal("invalid oldest unseen projection", oldest)
	}
	if next := rows[1].(map[string]any); next["incident"].(map[string]any)["id"] != "health_0000000000000001" {
		t.Fatal("equal timestamps did not use the stable incident key", next)
	}
	r, page := o.call(t, "GET", "/api/investigations?scope=open&offset=50&sort=oldest-unseen", nil, "", nil)
	if r.StatusCode != 200 || len(page["items"].([]any)) != 8 {
		t.Fatal("filtered second page", r.StatusCode)
	}
	after, err := o.app.store.HealthStates(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read changed durable states", err)
	}
	for _, query := range []string{"scope=all&sort=oldest-unseen", "sort=newest", "sort=oldest-unseen&sort=oldest-unseen"} {
		if r, _ := o.call(t, "GET", "/api/investigations?"+query, nil, "", nil); r.StatusCode != 400 {
			t.Fatal("unexpected query accepted", query, r.StatusCode)
		}
	}
}

func TestOldestUnseenWindowsIncidentProjectionsFilterBeforeLimit(t *testing.T) {
	o := newOperatorFixture(t, time.Hour)
	m, f := incidentInboxFixture(t, o)
	_, _ = o.login(t)
	before, err := m.store.WindowsIncidentSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Original defaults are untouched; an oldest request remains query-only.
	requested := readInbox(t, o, inboxPath+"?scope=active&ack=unacknowledged&limit=1&sort=oldest-unseen")
	if requested.Total != 3 || len(requested.Items) != 1 || requested.NextOffset == nil || *requested.NextOffset != 1 {
		t.Fatal("legacy route did not accept checked preset", requested)
	}
	after, err := m.store.WindowsIncidentSnapshot(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read changed assessment state", err)
	}
	for _, query := range []string{"sort=oldest-unseen", "scope=resolved&ack=unacknowledged&sort=oldest-unseen", "ack=unacknowledged&sort=oldest-unseen&sort=oldest-unseen", "ack=unacknowledged&sort=newest"} {
		if r, _ := o.call(t, "GET", inboxPath+"?"+query, nil, "", nil); r.StatusCode != 400 {
			t.Fatal("unexpected query accepted", query, r.StatusCode)
		}
	}
	input := f.inputs[0]
	disk := before.Capacities[input.DeviceID]
	original := disk.Incidents[0]
	disk.Incidents = nil
	// Project retained snapshots using synthetic times. The oldest row is
	// closed; the next oldest is seen; older valid rows must outrank new rows.
	before.Acknowledgements = map[string]store.WindowsIncidentAcknowledgement{}
	for n := 53; n >= 1; n-- {
		episode := original
		episode.ID = fmt.Sprintf("wcapacity_%016x", n)
		episode.OpenedAt = f.now.Add(time.Duration(n-100) * time.Minute)
		if n == 1 {
			episode.ResolvedAt, episode.ClosedReason = &f.now, "policy-changed"
		}
		if n == 2 {
			target := windowsInboxTarget(input, "disk", episode.ID, episode.OpenedAt)
			before.Acknowledgements[target.Key()] = store.WindowsIncidentAcknowledgement{AcknowledgedAt: f.now}
		}
		disk.Incidents = append(disk.Incidents, episode)
	}
	before.Capacities[input.DeviceID] = disk
	authority := map[string]windowscapacity.Input{input.DeviceID: input}
	q := windowsInboxQuery{Scope: "active", Ack: "unacknowledged", Limit: 1, oldestUnseen: true}
	legacy, err := projectWindowsInbox(before, authority, f.now, m.epoch, m.epoch, q)
	if err != nil || len(legacy.Items) != 1 || legacy.Items[0].IncidentID != "wcapacity_0000000000000003" || legacy.Total < 51 {
		t.Fatal("legacy projection did not find oldest unseen first", legacy, err)
	}
	complete, err := projectWindowsCompleteInbox(store.WindowsCompleteIncidentSnapshot{WindowsIncidentSnapshot: before}, authority, f.now, m.epoch, m.epoch, q)
	if err != nil || len(complete.Items) != 1 || complete.Items[0].Key != legacy.Items[0].Key || complete.Items[0].SourceKind != "assessment_v1" || complete.Total != legacy.Total {
		t.Fatal("complete projection lost authorized legacy ordering", complete, err)
	}
}

func TestOldestUnseenCompleteSourceRemainsReadOnlyAndDistinct(t *testing.T) {
	h, f, op := completeInboxHandlerFixture(t)
	before, err := h.app.store.WindowsCompleteIncidentSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	path := completeInboxPath + "?scope=active&ack=unacknowledged&limit=1&sort=oldest-unseen"
	v := completeInboxRead(t, h, op, path)
	if v.Total != 1 || len(v.Items) != 1 || v.Items[0].SourceKind != "windows_full_services" {
		t.Fatal("complete service source missing", v)
	}
	after, err := h.app.store.WindowsCompleteIncidentSnapshot(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read changed complete state", err)
	}
	if w := completeInboxRequest(h, op, "POST", completeInboxPath+"/acknowledge", map[string]any{"key": v.Items[0].Key}); w.Code != 200 {
		t.Fatal("existing acknowledgement path failed", w.Code)
	}
	if v := completeInboxRead(t, h, op, path); v.Total != 0 || v.Counts.Active != 1 || v.Counts.Acknowledged != 1 {
		t.Fatal("seen open incident must not appear in triage", v)
	}
	f.inputs[0].Authorized = false
	if v := completeInboxRead(t, h, op, path); v.Total != 0 || v.Coverage.UnavailableDevices != 1 {
		t.Fatal("unauthorized device must not appear in triage", v)
	}
}
