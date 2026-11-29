package windowssetup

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
	case "absence-unverified", "service-inspection":
		return "Setup could not verify that this host is fresh. Ask an administrator to inspect existing Tracebolt files and service status; do not delete anything."
	case "filesystem-unsupported":
		return "Check that Program Files and ProgramData are on NTFS volumes with persistent access controls."
	case "layout-invalid", "ancestor-ace", "ancestor-dacl", "ancestor-descriptor", "ancestor-open", "ancestor-owner", "ancestor-writer", "descriptor-query", "object-reparse", "path-binding":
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
