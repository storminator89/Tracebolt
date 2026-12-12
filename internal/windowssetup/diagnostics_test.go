package windowssetup

import (
	"strings"
	"testing"
)

func TestPreflightAdviceMatchesKnownCauseWithoutEcho(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{"elevation-required", "as administrator"},
		{"elevation-unverified", "check this process's elevation"},
		{"existing-service", "Leave existing files and services in place"},
		{"existing-resource", "Leave existing files and services in place"},
		{"absence-unverified", "could not verify"},
		{"service-access-denied", "service query and creation rights"},
		{"folder-access-denied", "Do not weaken permissions"},
		{"service-inspection", "sc.exe query TraceboltWindowsAgent"},
		{"directory-case", "case-insensitive"},
		{"object-reparse", "reparse point"},
		{"object-kind", "local disk folders"},
		{"object-metadata", "folder identity"},
		{"close-failed", "Windows handle"},
		{"filesystem-unsupported", "NTFS"},
		{"ancestor-owner", "Do not weaken permissions"},
		{"architecture-mismatch", "architecture"},
		{"cancelled", "canceled"},
		{"private-native-cause", "fresh-host requirements"},
	} {
		result := PreflightAdvice(tc.code)
		if !strings.Contains(result, tc.want) || strings.Contains(result, "private-native-cause") {
			t.Errorf("unexpected public advice for %s", tc.code)
		}
	}
}
