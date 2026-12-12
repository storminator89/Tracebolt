package windowssetup

// Manager checks expose a closed set of observations, not the underlying
// transport errors, response text, origins, or certificate material.
type managerCheckFailure uint8

const (
	ErrManagerProfile managerCheckFailure = iota + 1
	ErrManagerCertificate
	ErrManagerTimeout
	ErrManagerTransport
	ErrManagerResponse
	ErrManagerContract
)

func (f managerCheckFailure) Unwrap() error { return ErrCompatibility }

func (f managerCheckFailure) Error() string {
	switch f {
	case ErrManagerProfile:
		return "Check the selected manager address and trust settings in the public configuration."
	case ErrManagerCertificate:
		return "Certificate verification failed. Check the local clock, manager name and approved CA."
	case ErrManagerTimeout:
		return "The check timed out. Check connectivity from this PC and manager availability."
	case ErrManagerTransport:
		return "The request did not complete. Check the manager address and connection from this PC."
	case ErrManagerResponse:
		return "Unexpected HTTP response. Check the manager address and whether the service is available."
	case ErrManagerContract:
		return "The reply did not match the selected profile. Compare the manager ID, both addresses and Setup version."
	default:
		return "Check the manager address, connection, approved CA and Setup version."
	}
}

// PublicManagerFailure preserves only our direct, finite reasons. Never
// forward a transport cause or a caller's wrapper to the wizard.
func PublicManagerFailure(err error) error {
	if err == nil {
		return nil
	}
	reason, _ := err.(managerCheckFailure)
	return reason
}

// PreflightAdvice maps a package diagnostic to a fixed next step. It never
// interpolates caller input or describes a previous installation as safe to
// remove. Only the coordinator knows whether the current attempt made writes.
func PreflightAdvice(code string) string {
	switch code {
	case "elevation-required":
		return "Ask an authorized administrator to run the reviewed Setup as administrator."
	case "elevation-unverified":
		return "Ask an administrator to check this process's elevation."
	case "existing-resource", "existing-service":
		return "Existing Tracebolt state detected. This Setup is for fresh hosts only. Leave existing files and services in place for review."
	case "service-access-denied":
		return "Windows denied service access. Ask an administrator to check service query and creation rights."
	case "folder-access-denied":
		return "Windows denied file access. Ask an administrator to check Program Files and ProgramData. Do not weaken permissions."
	case "service-inspection":
		return "Setup could not verify service status. Ask an administrator to inspect it with sc.exe query TraceboltWindowsAgent. Do not remove the service."
	case "absence-unverified":
		return "Setup could not verify that this host is fresh. Ask an administrator to inspect existing Tracebolt files and service status; do not delete anything."
	case "filesystem-unsupported":
		return "Check that Program Files and ProgramData are on NTFS volumes with persistent access controls."
	case "directory-case":
		return "Setup could not confirm case-insensitive installation folders. Ask an administrator to inspect their case-sensitivity settings without changing them."
	case "object-reparse":
		return "An installation folder is a reparse point. Ask an administrator to review the folder layout; do not redirect or remove it."
	case "object-kind":
		return "Setup requires ordinary, online local disk folders. Ask an administrator to check the installation folder type and attributes."
	case "object-metadata":
		return "Windows could not confirm the installation folder identity. Ask an administrator to inspect its volume and metadata."
	case "close-failed":
		return "A Windows handle could not be closed cleanly. Stop and ask an administrator to review the failed preflight."
	case "layout-invalid", "ancestor-ace", "ancestor-dacl", "ancestor-descriptor", "ancestor-open", "ancestor-owner", "ancestor-writer", "descriptor-query", "path-binding":
		return "Ask an administrator to check the installation folders and their access controls. Do not weaken permissions."
	case "architecture-invalid", "architecture-mismatch", "payload-machine", "unsupported-platform":
		return "Check that the reviewed Setup package matches this Windows architecture."
	case "cancelled":
		return "Setup was canceled."
	default:
		return "Check the reviewed package, its public bootstrap export and the fresh-host requirements."
	}
}

const PreflightFailurePrefix = "Setup stopped before installation writes. No new service, identity or scope grants were created. "

// RetainedStateAdvice is also matched exactly by the read-only acceptance
// observer. A stopped or missing service is not evidence of a clean install.
const RetainedStateAdvice = ". Retained state may be incomplete or startup indeterminate. Do not rerun installation or delete state. Ask an administrator to check service status with sc.exe query TraceboltWindowsAgent; a missing service does not prove that files or identity are absent."
