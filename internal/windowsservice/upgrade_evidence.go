package windowsservice

import "reflect"

// UpgradeEvidence contains values already observed by a read-only inspector.
// The observation of the protected ownership receipt must be independent of
// the observations of the service and executable. This type does not establish
// path protection, freshness, or a lease over any of those objects.
type UpgradeEvidence struct {
	Layout           Layout
	ExecutableSHA256 string
	Service          Snapshot
	Ownership        Receipt
}

// UpgradeEvidenceState classifies known combinations, not upgrade progress,
// instructions, permissions, or proof of a successful installation.
type UpgradeEvidenceState string

const (
	UpgradeEvidenceUnknown                          UpgradeEvidenceState = "unknown"
	UpgradeEvidencePrevious                         UpgradeEvidenceState = "previous"
	UpgradeEvidenceCandidateExecutable              UpgradeEvidenceState = "candidate-executable"
	UpgradeEvidenceCandidateConfiguration           UpgradeEvidenceState = "candidate-configuration"
	UpgradeEvidenceCandidateReceipt                 UpgradeEvidenceState = "candidate-receipt"
	UpgradeEvidenceCandidateExecutableConfiguration UpgradeEvidenceState = "candidate-executable-and-configuration"
	UpgradeEvidenceCandidateExecutableReceipt       UpgradeEvidenceState = "candidate-executable-and-receipt"
	UpgradeEvidenceCandidateConfigurationReceipt    UpgradeEvidenceState = "candidate-configuration-and-receipt"
	UpgradeEvidenceCandidate                        UpgradeEvidenceState = "candidate"
)

// ClassifyUpgradeEvidence compares one observation against the original active
// receipt and the selected candidate digest. Those inputs must be independently
// established and kept by a future inspection coordinator; deriving them from
// the observation would be circular. Same layout, installation ID and service
// SID are required. Staged fresh-install receipts and modified startup policy
// are outside this model. The zero/unknown result cannot be reinterpreted as
// absence. No state is read, written, repaired or authorized by this function.
func ClassifyUpgradeEvidence(previous Receipt, candidateSHA256 string, observed UpgradeEvidence) UpgradeEvidenceState {
	l, err := layoutFromRoots(previous.Layout.ProgramFiles, previous.Layout.ProgramData)
	if err != nil || observed.Layout != l || !validHex(candidateSHA256, 32) || previous.ExecutableSHA256 == candidateSHA256 {
		return UpgradeEvidenceUnknown
	}
	oldConfig := configuration(l, previous.InstallationID, previous.ExecutableSHA256)
	if !matchesOwnershipReceipt(previous, l, 1, oldConfig) {
		return UpgradeEvidenceUnknown
	}
	s := observed.Service
	r := observed.Ownership
	if !s.Exists || s.State != Stopped || s.ProcessID != 0 || s.ServiceSID != previous.ServiceSID ||
		r.InstallationID != previous.InstallationID || r.ServiceSID != previous.ServiceSID {
		return UpgradeEvidenceUnknown
	}
	newConfig := configuration(l, previous.InstallationID, candidateSHA256)
	var candidateParts int
	switch observed.ExecutableSHA256 {
	case previous.ExecutableSHA256:
	case candidateSHA256:
		candidateParts |= 1
	default:
		return UpgradeEvidenceUnknown
	}
	switch {
	case reflect.DeepEqual(s.Configuration, oldConfig):
	case reflect.DeepEqual(s.Configuration, newConfig):
		candidateParts |= 2
	default:
		return UpgradeEvidenceUnknown
	}
	switch {
	case r.ExecutableSHA256 == previous.ExecutableSHA256 && matchesOwnershipReceipt(r, l, 1, oldConfig):
	case r.ExecutableSHA256 == candidateSHA256 && matchesOwnershipReceipt(r, l, 1, newConfig):
		candidateParts |= 4
	default:
		return UpgradeEvidenceUnknown
	}
	return [...]UpgradeEvidenceState{
		UpgradeEvidencePrevious,
		UpgradeEvidenceCandidateExecutable,
		UpgradeEvidenceCandidateConfiguration,
		UpgradeEvidenceCandidateExecutableConfiguration,
		UpgradeEvidenceCandidateReceipt,
		UpgradeEvidenceCandidateExecutableReceipt,
		UpgradeEvidenceCandidateConfigurationReceipt,
		UpgradeEvidenceCandidate,
	}[candidateParts]
}
