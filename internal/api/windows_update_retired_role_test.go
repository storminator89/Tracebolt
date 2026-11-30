package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"localrmm/internal/actionpermit"
	"localrmm/internal/operatorauth"
	fence "localrmm/internal/windowsmutationfence"
	job "localrmm/internal/windowsupdatejob"
)

var updateWindowsRetiredRoleFixture = flag.Bool("update-windows-retired-role-fixture", false, "Regenerate the synthetic Windows Update Go/UI retirement fixture")

func TestWindowsUpdateAPIRetiredReceiptAcrossRoles(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 10, 11, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }
	writer := newDownloadAPIFixtureAt(t, false, now, operatorauth.WindowsUpdateDownload)
	installer := newUpdateAPIFixture(t, []operatorauth.Capability{operatorauth.Read, operatorauth.WindowsUpdateInstall})
	reader := newUpdateAPIFixture(t, []operatorauth.Capability{operatorauth.Read})
	m := writer.handler.windowsUpdateJobs
	installer.handler.windowsUpdateJobs, reader.handler.windowsUpdateJobs = m, m
	ek := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, 32))

	if code, v := writer.call(t, "POST", "/request-download", downloadRequestBody(writer), nil); code != http.StatusOK {
		t.Fatal(code, v)
	}
	r, err := job.DecodeRecord(writer.store["jobs.json"])
	if err != nil {
		t.Fatal(err)
	}
	j := r.Jobs[0]
	challenge, err := job.VerifyChallenge(j.Challenge, r.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	shared := fence.Status{Active: true, Phase: "idle", Revision: 1}
	proof, err := job.SignStatement(job.Statement{Version: job.RelayVersion, Kind: "mutation", Binding: r.Consent.Binding, JobID: j.ID, ReferenceDigest: actionpermit.Digest(j.Challenge), Deadline: challenge.Deadline, IssuedAt: at.Unix(), ExpiresAt: at.Unix() + 60, Mutation: &shared}, ek)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Report(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if code, v := writer.call(t, "POST", "/approve-download", map[string]any{"previewId": j.ID, "previewDigest": j.Preview.Digest, "acknowledged": true}, nil); code != http.StatusOK {
		t.Fatal(code, v)
	}
	envelope, err := m.ClaimDownload(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	result := job.Result{
		Purpose: job.DownloadPurpose, JobID: j.ID, EnvelopeDigest: actionpermit.Digest(envelope), Attempted: true,
		Outcome: "succeeded", OperationResult: 2, RebootRequired: job.Unknown, CompletedAt: at.Unix(),
		AggregateResultKnown: true, AggregateHResultKnown: true, UpdateResultKnown: true, UpdateHResultKnown: true,
		NativeReturned: true, CleanupSucceeded: true, AggregateOperationResult: 2, DownloadedAfter: job.Yes,
	}
	proof, err = job.SignStatement(job.Statement{Version: job.DownloadRelayVersion, Kind: "result", Binding: r.Consent.Binding, JobID: j.ID, ReferenceDigest: result.EnvelopeDigest, Deadline: j.Preview.ExpiresAt, IssuedAt: at.Unix(), ExpiresAt: at.Unix() + 299, Result: &result}, ek)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Report(ctx, proof); err != nil {
		t.Fatal(err)
	}

	readDetail := func(f updateAPIFixture, suffix string) map[string]any {
		t.Helper()
		code, v := f.call(t, "GET", suffix, nil, nil)
		if code != http.StatusOK {
			t.Fatal(code, v)
		}
		return v
	}
	assertReceipt := func(v map[string]any, state string) {
		t.Helper()
		jv, _ := v["job"].(map[string]any)
		retirement, _ := jv["retirement"].(map[string]any)
		if jv["id"] != j.ID || jv["purpose"] != "download" || jv["state"] != "complete" || jv["preview"] != nil || retirement["state"] != state {
			t.Fatalf("wrong receipt state %q: %+v", state, v)
		}
	}
	assertReceipt(readDetail(writer, ""), "available")
	assertReceipt(readDetail(installer, ""), "blocked")
	retire := map[string]any{"jobId": j.ID, "occurrence": "1", "envelopeDigest": result.EnvelopeDigest, "resultDigest": actionpermit.Digest(proof), "acknowledged": true}
	before := bytes.Clone(writer.store["jobs.json"])
	for _, f := range []updateAPIFixture{installer, reader} {
		if code, _ := f.call(t, "POST", "/retire-download", retire, nil); code != http.StatusForbidden {
			t.Fatal("opposite or missing role retired the download", code)
		}
	}
	if !bytes.Equal(before, writer.store["jobs.json"]) {
		t.Fatal("denied writes or reads changed the stored job")
	}
	at = at.Add(time.Second)
	if code, v := writer.call(t, "POST", "/retire-download", retire, nil); code != http.StatusOK {
		t.Fatal(code, v)
	}
	assertReceipt(readDetail(installer, "?jobId="+j.ID), "blocked")
	claim, err := m.ClaimRetirement(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := job.VerifyRetirement(claim, r.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	proof, err = job.SignRetirementReport(job.RetirementReport{Version: job.RetirementVersion, Binding: permit.Binding, JobID: j.ID, Selection: j.Selection, Occurrence: permit.Occurrence, ReferenceDigest: actionpermit.Digest(claim), EnvelopeDigest: permit.EnvelopeDigest, ResultDigest: permit.ResultDigest, ReleaseDigest: actionpermit.Digest([]byte("synthetic released owner")), IssuedAt: at.Unix(), ExpiresAt: permit.ExpiresAt}, ek)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Report(ctx, proof); err != nil {
		t.Fatal(err)
	}

	latest := readDetail(installer, "")
	assertReceipt(latest, "retired")
	if latest["retiredFloor"] != "1" || latest["available"] != true || latest["downloadAvailable"] != nil {
		t.Fatal("completed download must leave the installation slot available only", latest)
	}
	assertReceipt(readDetail(installer, "?jobId="+j.ID), "retired")
	assertReceipt(readDetail(reader, ""), "retired")
	history := readDetail(installer, "?history=1")
	rows, _ := history["jobs"].([]any)
	if len(rows) != 1 || history["retiredFloor"] != "1" || history["remainingCapacity"] != float64(1) {
		t.Fatal("retired history and detail do not agree", history)
	}
	row := rows[0].(map[string]any)
	if retired := row["retirement"].(map[string]any); row["id"] != j.ID || retired["state"] != "retired" || retired["retiredAt"] != float64(at.Unix()) {
		t.Fatal("retirement evidence changed in history", history)
	}

	// A subsequent ordinary request compacts the old job. Its immutable receipt
	// must still decode when opened from the history via exact GET.
	next := downloadRequestBody(installer)
	next["requestId"] = "update_" + strings.Repeat("7", 32)
	if code, v := installer.call(t, "POST", "/request", next, nil); code != http.StatusOK {
		t.Fatal("next permitted install request did not reach the manager", code, v)
	}
	r, err = job.DecodeRecord(writer.store["jobs.json"])
	if err != nil || len(r.Jobs) != 1 || r.Jobs[0].ID != next["requestId"] || r.Jobs[0].Download() || len(r.Recent) != 1 || r.Recent[0].JobID != j.ID {
		t.Fatal("next permitted request did not compact the retired download", err)
	}
	archived := readDetail(installer, "?jobId="+j.ID)
	assertReceipt(archived, "retired")

	fixture := map[string]any{"actorId": installer.session.ActorID(), "latest": latest, "archived": archived, "history": history}
	raw, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	const path = "../../web/src/windows-update-retired-role-go-fixture.json"
	if *updateWindowsRetiredRoleFixture {
		if err = os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, raw) {
		t.Fatal("Go/UI retirement fixture differs; review and explicitly regenerate synthetic bytes")
	}
}
