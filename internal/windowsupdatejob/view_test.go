package windowsupdatejob

import (
	"context"
	"testing"
	"time"

	"localrmm/internal/actionpermit"
)

func TestDetailAndHistoryShareExpiryButPreviewIsActorScoped(t *testing.T) {
	for _, stage := range []string{"requested", "preview", "approved"} {
		t.Run(stage, func(t *testing.T) {
			f := fixture(t)
			ctx, device := context.Background(), f.consent.Binding.DeviceID
			var deadline int64
			switch stage {
			case "requested":
				f.m.source = nil // Use the signed on-demand request, without an executor.
				f.request(t)
				ch, err := VerifyChallenge(f.m.record.Jobs[0].Challenge, f.m.record.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				deadline = ch.Deadline
			case "preview":
				f.request(t)
				deadline = f.m.record.Jobs[0].Preview.ExpiresAt
			case "approved":
				f.approve(t)
				deadline = f.m.record.Jobs[0].Preview.ExpiresAt
			}
			for _, now := range []int64{deadline - 1, deadline} {
				f.at = time.Unix(now, 0).UTC()
				h, err := f.m.History(ctx, device)
				if err != nil || len(h.Jobs) != 1 {
					t.Fatalf("history: %v, %v", h, err)
				}
				state, reason := stage, "job_pending_or_intervention"
				if now == deadline {
					state, reason = "expired", "ready"
				}
				if h.Jobs[0].State != state || h.Available != (now == deadline) || h.Reason != reason {
					t.Fatalf("unexpected history at %d: %+v", now, h)
				}
				for _, actor := range []string{f.actor, "operator_77777777777777777777777777777777"} {
					v, err := f.m.View(ctx, device, actor, f.id)
					if err != nil || v.Job == nil || v.Job.State != state || v.Available != h.Available || v.Reason != h.Reason {
						t.Fatalf("detail differs at %d: %+v, %v", now, v, err)
					}
					if (v.Job.Preview != nil) != (state == "preview" && actor == f.actor) {
						t.Fatalf("%s: unexpected preview visibility at %d", stage, now)
					}
					if v.Job.Preview != nil {
						v.Job.Preview.Readiness.Selection.Revision++
						if f.m.record.Jobs[0].Preview.Readiness.Selection != f.source.value.Selection {
							t.Fatal("returned preview changed durable-state snapshot")
						}
					}
				}
			}
		})
	}
}

func TestReturnedDetailAndHistoryCannotChangeCompletedResult(t *testing.T) {
	f := fixture(t)
	ctx, device := context.Background(), f.consent.Binding.DeviceID
	envelope := f.approve(t)
	if _, err := f.m.Claim(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	r := Result{JobID: f.id, EnvelopeDigest: actionpermit.Digest(envelope), Outcome: "succeeded", Attempted: true, OperationResult: 2, RebootRequired: No, CompletedAt: f.at.Unix()}
	if err := f.m.Submit(ctx, r); err != nil {
		t.Fatal(err)
	}
	v, err := f.m.View(ctx, device, f.actor)
	if err != nil || v.Job == nil || v.Job.Result == nil {
		t.Fatalf("missing completed job: %v", err)
	}
	h, err := f.m.History(ctx, device)
	if err != nil || len(h.Jobs) != 1 || h.Jobs[0].Result == nil {
		t.Fatalf("missing completed history: %v", err)
	}
	v.Job.Result.Outcome = "changed detail"
	h.Jobs[0].Result.Outcome = "changed history"
	if *f.m.record.Jobs[0].Result != r {
		t.Fatal("returned result changed manager evidence")
	}
}

func TestPublicSnapshotShapeAndScheduledPointers(t *testing.T) {
	f := reusableManagerFixture(t, true)
	ctx, device := context.Background(), f.consent.Binding.DeviceID
	detail := func() View {
		t.Helper()
		v, err := f.m.View(ctx, device, f.actor)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	history := func() History {
		t.Helper()
		h, err := f.m.History(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if v := detail(); v.Job != nil || v.Mutation != nil {
		t.Fatal("empty view should have no job or observation")
	}
	if h := history(); h.Jobs == nil || len(h.Jobs) != 0 {
		t.Fatal("empty history must be a non-nil, empty list")
	}
	a := approveSchedule(t, f)
	if err := f.m.Report(ctx, backgroundSharedReport(t, f, f.at.Unix(), false, 1)); err != nil {
		t.Fatal(err)
	}
	v, h := detail(), history()
	if v.Job == nil || v.Mutation == nil || v.Job.Schedule == nil || v.Job.Retirement == nil || len(h.Jobs) != 1 || h.Jobs[0].Schedule == nil || h.Jobs[0].Retirement == nil {
		t.Fatal("missing scheduled evidence")
	}
	if v.Job.Preview != nil || v.Job.Result != nil || h.Jobs[0].Result != nil || h.RemainingCapacity != 0 || h.Reason != "job_pending_or_intervention" {
		t.Fatal("reserved reusable slot presented as a preview, result, or exhausted grant")
	}
	v.Mutation.Revision++
	v.Job.Schedule.Digest = ""
	v.Job.Retirement.State = ""
	if h.Jobs[0].Schedule.Digest != a.Digest || h.Jobs[0].Retirement.State != "blocked" {
		t.Fatal("view changed independent history")
	}
	h.Jobs[0].Schedule.Digest = ""
	h.Jobs[0].Retirement.State = ""
	if again := detail(); again.Mutation.Revision != 1 || again.Job.Schedule.Digest != a.Digest || again.Job.Retirement.State != "blocked" {
		t.Fatal("returned pointers changed a later snapshot")
	}
}
