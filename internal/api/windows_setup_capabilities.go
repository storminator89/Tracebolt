package api

import (
	"encoding/json"
	"net/http"

	"localrmm/internal/windowssetup"
)

type windowsSetupContract func(manager, enrollment, agent string) windowssetup.Capabilities

// Match only advertised protocol versions. An unknown path is not a capability.
func windowsSetupContractForPath(path string) windowsSetupContract {
	switch path {
	case windowssetup.CapabilitiesPath:
		return windowssetup.Expected
	case windowssetup.ReadAdminCapabilitiesPath:
		return windowssetup.ExpectedReadAdmin
	case windowssetup.ReadAdminCapabilitiesPathV2:
		return windowssetup.ExpectedReadAdminV2
	case windowssetup.ReadAdminCapabilitiesPathV3:
		return windowssetup.ExpectedReadAdminV3
	case windowssetup.ReadAdminCapabilitiesPathV4:
		return windowssetup.ExpectedReadAdminV4
	case windowssetup.ReadAdminCapabilitiesPathV5:
		return windowssetup.ExpectedReadAdminV5
	case windowssetup.ReadAdminCapabilitiesPathV6:
		return windowssetup.ExpectedReadAdminV6
	case windowssetup.ReadAdminCapabilitiesPathV7:
		return windowssetup.ExpectedReadAdminV7
	case windowssetup.ReadAdminCapabilitiesPathV8:
		return windowssetup.ExpectedReadAdminV8
	case windowssetup.ReadAdminCapabilitiesPathV9:
		return windowssetup.ExpectedReadAdminV9
	case windowssetup.ReadAdminCapabilitiesPathV10:
		return windowssetup.ExpectedReadAdminV10
	default:
		return nil
	}
}

// This static compatibility advertisement is not a download, trust
// grant, enrollment capability or claim of native/released Setup acceptance.
func (h *operatorHandler) windowsSetupCapabilities(w http.ResponseWriter, r *http.Request, contract windowsSetupContract) {
	if h.windowsEnrollment == nil || h.windowsEnrollment.enrollment == nil {
		fail(w, 404, "windows_setup_unavailable", "A compatible Windows enrollment manager is required.")
		return
	}
	if r.Method != http.MethodGet {
		fail(w, 405, "method_not_allowed", "Method is unsupported.")
		return
	}
	if !admitPublicMetadata(w, r, &h.bootstrapAdmission) {
		return
	}
	b := h.windowsEnrollment.enrollmentBootstrap
	raw, err := json.Marshal(contract(b.ManagerInstanceID, b.EnrollmentOrigin, b.AgentOrigin))
	if err != nil || len(raw) > 2048 {
		fail(w, 503, "capabilities_unavailable", "Capabilities are unavailable.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
