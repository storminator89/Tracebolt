// Package windowsaccountupdates carries observations from a separately approved
// Windows login session. A report is not signed service telemetry or a grant.
package windowsaccountupdates

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"localrmm/internal/windowspatchcontext"
	"localrmm/internal/windowsupdates"
)

const SchemaVersion = "tracebolt.windows-account-update-report.v1"
const MaxReportBytes = 50 << 10

var ErrReport = errors.New("invalid Windows account update report")

type Report struct {
	SchemaVersion string                      `json:"schemaVersion"`
	CollectedAt   time.Time                   `json:"collectedAt"`
	History       windowspatchcontext.History `json:"history"`
	Cache         windowsupdates.Cache        `json:"cache"`
}

func (r Report) Validate() error {
	if r.SchemaVersion != SchemaVersion || windowspatchcontext.ValidateHistory(r.History, r.CollectedAt) != nil || windowsupdates.ValidateCache(r.Cache) != nil {
		return ErrReport
	}
	return nil
}

func DecodeReport(raw []byte) (Report, error) {
	var r Report
	if len(raw) == 0 || len(raw) > MaxReportBytes || !utf8.Valid(raw) {
		return r, ErrReport
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || r.Validate() != nil {
		return Report{}, ErrReport
	}
	encoded, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, encoded) {
		return Report{}, ErrReport
	}
	return r, nil
}
