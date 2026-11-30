package windowsupdatejob

import (
	"context"

	"localrmm/internal/enrollmentcrypto"
	fence "localrmm/internal/windowsmutationfence"
)

type View struct {
	DownloadAvailable    bool          `json:"downloadAvailable,omitempty"`
	DownloadEnabled      bool          `json:"downloadEnabled,omitempty"`
	ReusableJobs         bool          `json:"reusableJobs,omitempty"`
	GrantExpiresAt       int64         `json:"grantExpiresAt,omitempty"`
	RetiredFloor         uint64        `json:"retiredFloor,string,omitempty"`
	BackgroundScheduling bool          `json:"backgroundScheduling,omitempty"`
	BackgroundExecutor   bool          `json:"backgroundExecutor,omitempty"`
	ExecutorAvailability string        `json:"executorAvailability,omitempty"`
	ExecutorObservedAt   int64         `json:"executorObservedAt,omitempty"`
	Coordinated          bool          `json:"coordinated,omitempty"`
	Mutation             *fence.Status `json:"mutation,omitempty"`
	MutationCapturedAt   int64         `json:"mutationCapturedAt,omitempty"`
	Version              string        `json:"version"`
	DeviceID             string        `json:"deviceId"`
	ServerNow            int64         `json:"serverNow"`
	Available            bool          `json:"available"`
	Reason               string        `json:"reason"`
	Job                  *PublicJob    `json:"job"`
	SchedulingAvailable  bool          `json:"schedulingAvailable,omitempty"`
	SchedulingRevoked    bool          `json:"schedulingRevoked,omitempty"`
}
type PublicJob struct {
	Purpose      string          `json:"purpose,omitempty"`
	Occurrence   uint64          `json:"occurrence,string,omitempty"`
	ResultDigest string          `json:"resultDigest,omitempty"`
	Retirement   *RetirementView `json:"retirement,omitempty"`
	ID           string          `json:"id"`
	Selection    Selection       `json:"selection"`
	State        string          `json:"state"`
	Reason       string          `json:"reason"`
	Preview      *Preview        `json:"preview"`
	Result       *Result         `json:"result"`
	Schedule     *ScheduleView   `json:"schedule,omitempty"`
}

func (m *Manager) View(ctx context.Context, device, actor string, ids ...string) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := View{Version: Version, DeviceID: device}
	if device != m.Binding().DeviceID || len(ids) > 1 || len(ids) == 1 && !enrollmentcrypto.ValidID(ids[0], "update_") {
		return v, ErrInvalid
	}
	e := m.transaction(ctx, func(_ Current, n int64) error {
		v.ServerNow = n
		if m.record.Consent.Reusable() {
			v.ReusableJobs = true
			v.GrantExpiresAt = m.record.Consent.ExpiresAt
			v.RetiredFloor = m.record.RetiredFloor
		}
		v.Coordinated = m.record.Consent.MutationPlanDigest != ""
		if m.record.Consent.Background() {
			v.BackgroundScheduling = m.record.Consent.ScheduleAcknowledged
			v.BackgroundExecutor = true
			v.ExecutorAvailability = "unknown"
		}
		if len(m.record.MutationReport) > 0 {
			report, _ := VerifyStatement(m.record.MutationReport, m.record.ExecutorPublicKey)
			v.Mutation = report.Mutation
			v.MutationCapturedAt = report.IssuedAt
			if v.BackgroundExecutor && report.Kind == "mutation" && report.Mutation != nil && report.Mutation.Active && report.IssuedAt <= n && n-report.IssuedAt < 60 && n < report.ExpiresAt {
				v.ExecutorAvailability = "verified_recent"
				v.ExecutorObservedAt = report.IssuedAt
			}
		}
		v.SchedulingAvailable = m.schedulingAvailable(actor)
		v.SchedulingRevoked = m.record.ScheduleRevokedAt != 0
		v.Available, v.Reason, _ = m.availability(n)
		v.DownloadEnabled = m.record.Consent.DownloadEnabled()
		v.DownloadAvailable = v.DownloadEnabled && v.Available
		var err error
		v.Job, err = m.record.jobDetail(actor, n, ids)
		return err
	})
	if e != nil {
		return View{}, e
	}
	return v, nil
}

// availability describes the validated snapshot inside the caller's transaction.
// An idle slot in a reusable grant is distinct from lifetime one-use capacity.
func (m *Manager) availability(n int64) (available bool, reason string, remaining int) {
	if m.record.Consent.Reusable() {
		remaining = 1
		for _, j := range m.record.Jobs {
			if j.Occurrence != 0 && len(j.RetireReport) == 0 {
				remaining = 0
				break
			}
		}
	} else {
		remaining = MaxJobs - reservedOperations(m.record)
		if remaining <= 0 {
			return false, "capacity_exhausted", remaining
		}
	}
	if m.blocked(n, "") {
		return false, "job_pending_or_intervention", remaining
	}
	return true, "ready", remaining
}

// jobDetail resolves the latest or an exact job, never falling back from a
// missing ID to another job. Only the requester sees a live unscheduled preview.
func (r *Record) jobDetail(actor string, n int64, ids []string) (*PublicJob, error) {
	if len(r.Jobs) == 0 {
		if len(ids) > 0 {
			return nil, ErrConflict
		}
		return nil, nil
	}
	if len(ids) == 0 {
		return r.detailForActor(r.Jobs[len(r.Jobs)-1], actor, n), nil
	}
	for _, j := range r.Jobs {
		if j.ID == ids[0] {
			return r.detailForActor(j, actor, n), nil
		}
	}
	for _, old := range r.Recent {
		if old.JobID == ids[0] {
			p := retiredPublicJob(old)
			return &p, nil
		}
	}
	return nil, ErrConflict
}

func (r *Record) detailForActor(j Job, actor string, n int64) *PublicJob {
	p := publicJob(j, n, r.PublicKey)
	if j.Schedule == nil && j.ActorID == actor && p.State == "preview" {
		preview := *j.Preview
		p.Preview = &preview
	}
	return &p
}

// publicJob returns an independent presentation snapshot for both detail and
// history. Never attach mutable pointers owned by the validated record.
func publicJob(j Job, n int64, key []byte) PublicJob {
	p := PublicJob{Purpose: j.Purpose, ID: j.ID, Selection: j.Selection, State: j.State, Reason: j.Reason}
	if j.Result != nil {
		result := *j.Result
		p.Result = &result
	}
	if j.Occurrence != 0 {
		p.Occurrence = j.Occurrence
		p.Retirement = retirementView(j, n)
		if len(j.ResultReport) > 0 {
			p.ResultDigest = digestBytes(j.ResultReport)
		}
	}
	if j.State == "requested" {
		challenge, _ := VerifyChallenge(j.Challenge, key)
		if n >= challenge.Deadline {
			p.State = "expired"
		}
	}
	if j.Preview != nil && (j.State == "approved" || j.State == "preview") && n >= j.Preview.ExpiresAt {
		p.State = "expired"
	}
	if j.Schedule != nil {
		p.Schedule = scheduleView(j)
		if p.State == "expired" || !scheduleActive(j, n) && (j.State == "scheduled" || j.State == "requested" || j.State == "approved") {
			p.State = "schedule_expired"
		}
	}
	return p
}
