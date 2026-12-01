package windowsservice

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func upgradeFixture(t *testing.T) (Receipt, Receipt, UpgradeEvidence) {
	t.Helper()
	l := fixtureBackend(t).layout
	id, old, next := strings.Repeat("2", 32), fixtureHash, strings.Repeat("b", 64)
	receipt := func(hash string) Receipt {
		return Receipt{
			Version: 1, Complete: true, Layout: l, InstallationID: id, ExecutableSHA256: hash,
			ConfigurationSHA256: digestConfig(configuration(l, id, hash)), ServiceSID: fixtureSID,
		}
	}
	return receipt(old), receipt(next), UpgradeEvidence{
		Layout: l, ExecutableSHA256: old, Ownership: receipt(old),
		Service: Snapshot{
			Exists: true, State: Stopped, ServiceSID: fixtureSID,
			Configuration: configuration(l, id, old),
		},
	}
}

func TestClassifyUpgradeEvidenceAllKnownCombinations(t *testing.T) {
	for _, tc := range []struct {
		executable, config, receipt bool
		want                        UpgradeEvidenceState
	}{
		{false, false, false, UpgradeEvidencePrevious},
		{true, false, false, UpgradeEvidenceCandidateExecutable},
		{false, true, false, UpgradeEvidenceCandidateConfiguration},
		{false, false, true, UpgradeEvidenceCandidateReceipt},
		{true, true, false, UpgradeEvidenceCandidateExecutableConfiguration},
		{true, false, true, UpgradeEvidenceCandidateExecutableReceipt},
		{false, true, true, UpgradeEvidenceCandidateConfigurationReceipt},
		{true, true, true, UpgradeEvidenceCandidate},
	} {
		t.Run(string(tc.want), func(t *testing.T) {
			previous, next, observed := upgradeFixture(t)
			if tc.executable {
				observed.ExecutableSHA256 = next.ExecutableSHA256
			}
			if tc.config {
				observed.Service.Configuration = configuration(next.Layout, next.InstallationID, next.ExecutableSHA256)
			}
			if tc.receipt {
				observed.Ownership = next
			}
			// A historical stopped-service exit code is not an ownership field
			// or proof that this observation describes a healthy deployment.
			observed.Service.Win32ExitCode = 1077
			if got := ClassifyUpgradeEvidence(previous, next.ExecutableSHA256, observed); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClassifyUpgradeEvidenceRejectsUnknown(t *testing.T) {
	otherHash := strings.Repeat("c", 64)
	otherID := strings.Repeat("3", 32)
	const otherSID = "S-1-5-80-2-3-4-5-6"
	for _, tc := range []struct {
		name   string
		change func(*Receipt, *string, *UpgradeEvidence)
	}{
		{"missing-baseline", func(p *Receipt, _ *string, _ *UpgradeEvidence) { *p = Receipt{} }},
		{"baseline-version", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.Version = 2 }},
		{"baseline-incomplete", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.Complete = false }},
		{"baseline-invalid-hash", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.ExecutableSHA256 = "short" }},
		{"baseline-invalid-id", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.InstallationID = "short" }},
		{"baseline-invalid-sid", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.ServiceSID = "S-1-5-18" }},
		{"baseline-config", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.ConfigurationSHA256 = otherHash }},
		{"baseline-derived-path", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.Layout.StateRoot = p.Layout.ProgramData }},
		{"baseline-root", func(p *Receipt, _ *string, _ *UpgradeEvidence) { p.Layout.ProgramFiles = "relative" }},
		{"candidate-same", func(p *Receipt, n *string, _ *UpgradeEvidence) { *n = p.ExecutableSHA256 }},
		{"candidate-missing", func(_ *Receipt, n *string, _ *UpgradeEvidence) { *n = "" }},
		{"candidate-uppercase", func(_ *Receipt, n *string, _ *UpgradeEvidence) { *n = strings.ToUpper(*n) }},
		{"observed-layout", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Layout.StateRoot = o.Layout.ProgramData }},
		{"observed-hash-missing", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.ExecutableSHA256 = "" }},
		{"observed-hash-other", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.ExecutableSHA256 = otherHash }},
		{"absent", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service = Snapshot{} }},
		{"running", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.State = Running }},
		{"stop-pending", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.State = StopPending }},
		{"start-pending", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.State = StartPending }},
		{"stopped-with-pid", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.ProcessID = 5 }},
		{"service-sid", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.ServiceSID = otherSID }},
		{"service-description", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.Configuration.Description += " stale" }},
		{"scm-binary-path", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.Configuration.BinaryPath = "different" }},
		{"scm-startup", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.Configuration.StartType = 4 }},
		{"scm-privileges", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.Configuration.RequiredPrivileges = nil }},
		{"scm-account", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Service.Configuration.Account += " other" }},
		{"receipt-missing", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership = Receipt{} }},
		{"receipt-incomplete", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership.Complete = false }},
		{"receipt-version", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership.Version = 2 }},
		{"receipt-installation", func(_ *Receipt, _ *string, o *UpgradeEvidence) {
			o.Ownership.InstallationID = otherID
			o.Ownership.ConfigurationSHA256 = digestConfig(configuration(o.Layout, otherID, o.ExecutableSHA256))
		}},
		{"receipt-sid", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership.ServiceSID = otherSID }},
		{"receipt-layout", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership.Layout = Layout{} }},
		{"receipt-config", func(_ *Receipt, _ *string, o *UpgradeEvidence) { o.Ownership.ConfigurationSHA256 = otherHash }},
		{"receipt-internally-mixed", func(_ *Receipt, n *string, o *UpgradeEvidence) { o.Ownership.ExecutableSHA256 = *n }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous, next, observed := upgradeFixture(t)
			tc.change(&previous, &next.ExecutableSHA256, &observed)
			if got := ClassifyUpgradeEvidence(previous, next.ExecutableSHA256, observed); got != UpgradeEvidenceUnknown {
				t.Fatalf("unknown evidence classified as %q", got)
			}
		})
	}
}

func TestUpgradeEvidenceDoesNotRelaxOrdinaryStart(t *testing.T) {
	for _, changed := range []string{"executable-only", "configuration-only"} {
		t.Run(changed, func(t *testing.T) {
			previous, next, observed := upgradeFixture(t)
			want := UpgradeEvidenceCandidateExecutable
			if changed == "executable-only" {
				observed.ExecutableSHA256 = next.ExecutableSHA256
			} else {
				observed.Service.Configuration = configuration(next.Layout, next.InstallationID, next.ExecutableSHA256)
				want = UpgradeEvidenceCandidateConfiguration
			}
			if got := ClassifyUpgradeEvidence(previous, next.ExecutableSHA256, observed); got != want {
				t.Fatalf("classification %q, want %q", got, want)
			}
			b := &fakeBackend{layout: observed.Layout, hash: observed.ExecutableSHA256, s: &fakeService{snapshot: observed.Service}}
			if _, err := apply(context.Background(), b, previous, startAccess); !errors.Is(err, ErrMismatch) || b.s.starts != 0 {
				t.Fatalf("partial evidence allowed ordinary Start: %v, starts = %d", err, b.s.starts)
			}
		})
	}
}
