package windowsupdatejob

import "context"

const HistoryVersion = "tracebolt.windows-selected-update-history.v1"

type JobSummary struct {
	Purpose     string          `json:"purpose,omitempty"`
	Occurrence  uint64          `json:"occurrence,string,omitempty"`
	Retirement  *RetirementView `json:"retirement,omitempty"`
	ID          string          `json:"id"`
	Selection   Selection       `json:"selection"`
	State       string          `json:"state"`
	Reason      string          `json:"reason"`
	Result      *Result         `json:"result"`
	RequestedAt int64           `json:"requestedAt"`
	ApprovedAt  int64           `json:"approvedAt"`
	ClaimedAt   int64           `json:"claimedAt"`
	Schedule    *ScheduleView   `json:"schedule,omitempty"`
}
type History struct {
	ReusableJobs      bool         `json:"reusableJobs,omitempty"`
	GrantExpiresAt    int64        `json:"grantExpiresAt,omitempty"`
	RetiredFloor      uint64       `json:"retiredFloor,string,omitempty"`
	Version           string       `json:"version"`
	DeviceID          string       `json:"deviceId"`
	ServerNow         int64        `json:"serverNow"`
	Available         bool         `json:"available"`
	Reason            string       `json:"reason"`
	RemainingCapacity int          `json:"remainingCapacity"`
	Jobs              []JobSummary `json:"jobs"`
}

func (m *Manager) History(ctx context.Context, device string) (History, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if device != m.Binding().DeviceID {
		return History{}, ErrInvalid
	}
	h := History{Version: HistoryVersion, DeviceID: device, Jobs: []JobSummary{}}
	err := m.transaction(ctx, func(_ Current, n int64) error {
		h.ServerNow = n
		h.Available, h.Reason, h.RemainingCapacity = m.availability(n)
		if m.record.Consent.Reusable() {
			h.ReusableJobs = true
			h.GrantExpiresAt = m.record.Consent.ExpiresAt
			h.RetiredFloor = m.record.RetiredFloor
		}
		for i := len(m.record.Jobs) - 1; i >= 0; i-- {
			j := m.record.Jobs[i]
			p := publicJob(j, n, m.record.PublicKey)
			h.Jobs = append(h.Jobs, JobSummary{Purpose: p.Purpose, ID: j.ID, Selection: j.Selection, State: p.State, Reason: p.Reason, Result: p.Result, RequestedAt: j.RequestedAt, ApprovedAt: j.ApprovedAt, ClaimedAt: j.ClaimedAt, Schedule: p.Schedule, Occurrence: p.Occurrence, Retirement: p.Retirement})
		}
		for i := len(m.record.Recent) - 1; i >= 0; i-- {
			old := m.record.Recent[i]
			duplicate := false
			for _, j := range h.Jobs {
				if j.ID == old.JobID {
					duplicate = true
				}
			}
			if !duplicate {
				p := retiredPublicJob(old)
				h.Jobs = append(h.Jobs, JobSummary{Purpose: p.Purpose, ID: old.JobID, Selection: old.Selection, State: p.State, Reason: p.Reason, Result: p.Result, RequestedAt: old.RequestedAt, ApprovedAt: old.ApprovedAt, ClaimedAt: old.ClaimedAt, Occurrence: old.Occurrence, Retirement: p.Retirement})
			}
		}
		return nil
	})
	if err != nil {
		return History{}, err
	}
	return h, nil
}
