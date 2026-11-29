package windowspackage

import (
	"errors"
	"testing"
)

// Only scalar fixtures: no real token, privilege change or desktop session.
func TestElevationQueryRequiresCompleteEvidence(t *testing.T) {
	private := errors.New("private native cause must not escape")
	for _, tc := range []struct {
		name               string
		flag, size         uint32
		queryErr, closeErr error
		want               string
	}{
		{"complete limited", 0, 4, nil, nil, "elevation-required"},
		{"complete elevated", 1, 4, nil, nil, "none"},
		{"nonzero BOOL", 7, 4, nil, nil, "none"},
		{"query denied", 0, 0, private, nil, "elevation-unverified"},
		{"partial result and error", 1, 4, private, nil, "elevation-unverified"},
		{"truncated zero", 0, 1, nil, nil, "elevation-unverified"},
		{"oversized elevated", 1, 8, nil, nil, "elevation-unverified"},
		{"close failed", 1, 4, nil, private, "close-failed"},
		{"query and close failed", 0, 0, private, private, "close-failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkedElevation(tc.flag, tc.size, tc.queryErr, tc.closeErr)
			if Code(err) != tc.want || errors.Is(err, private) || (err != nil && err.Error() != "Windows package: "+tc.want) {
				t.Fatalf("unexpected public elevation outcome: %s", Code(err))
			}
		})
	}
}
