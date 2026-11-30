package enrollmenttransport

import (
	"strings"

	"localrmm/internal/windowsactionwire"
	"localrmm/internal/windowseventwire"
	"localrmm/internal/windowsfullprocesseswire"
	"localrmm/internal/windowsfullserviceswire"
	"localrmm/internal/windowsfullsoftwarewire"
	"localrmm/internal/windowshistorywire"
	"localrmm/internal/windowsnetworkcontextwire"
	"localrmm/internal/windowsusersoftwarewire"
)

// WindowsAgentRoute is a path classification, not authorization. The ingress
// still checks the exact transport, request shape and device for every request.
type WindowsAgentRoute uint8

const (
	windowsRouteOther WindowsAgentRoute = iota
	windowsRouteReserved
	windowsRouteTelemetry
	windowsRouteServiceActions
	windowsRouteEventContent
	windowsRouteEventHistory
	windowsRouteFullServices
	windowsRouteFullSoftware
	windowsRouteUserSoftware
	windowsRouteFullProcesses
	windowsRouteNetworkContext
	windowsRouteUpdateJobs
	windowsRouteSoftwareJobs
	windowsRouteManagedMSI
)

const windowsAgentTelemetryPath = "/v1/windows/agent/telemetry"

// Reserved reports whether the path belongs exclusively to the Windows side,
// including unknown operations. Such paths must never reach the primary store.
func (r WindowsAgentRoute) Reserved() bool { return r != windowsRouteOther }

// Known reports whether the exact path is handled by the Windows ingress.
func (r WindowsAgentRoute) Known() bool {
	return r >= windowsRouteTelemetry && r <= windowsRouteManagedMSI
}

// ClassifyWindowsAgentRoute is shared by the LAN listener and the ingress.
// Paths are matched as supplied, without normalizing or rewriting the URL.
func ClassifyWindowsAgentRoute(path string) WindowsAgentRoute {
	switch {
	case path == windowsAgentTelemetryPath:
		return windowsRouteTelemetry
	case windowsactionwire.ValidPath(path):
		return windowsRouteServiceActions
	case windowseventwire.ValidPath(path):
		return windowsRouteEventContent
	case windowshistorywire.ValidPath(path):
		return windowsRouteEventHistory
	case windowsfullserviceswire.ValidPath(path):
		return windowsRouteFullServices
	case windowsfullsoftwarewire.ValidPath(path):
		return windowsRouteFullSoftware
	case windowsusersoftwarewire.ValidPath(path):
		return windowsRouteUserSoftware
	case windowsfullprocesseswire.ValidPath(path):
		return windowsRouteFullProcesses
	case windowsnetworkcontextwire.ValidPath(path):
		return windowsRouteNetworkContext
	case windowsUpdateJobBodyLimit(path) > 0:
		return windowsRouteUpdateJobs
	case windowsSoftwareJobBodyLimit(path) > 0:
		return windowsRouteSoftwareJobs
	case managedMSIBodyLimit(path) > 0:
		return windowsRouteManagedMSI
	}
	for _, prefix := range [...]string{
		"/v1/windows/", windowsactionwire.PathPrefix, windowseventwire.PathPrefix,
		windowshistorywire.PathPrefix, windowsUpdateJobsPrefix, windowsSoftwareJobsPrefix,
		windowsManagedMSIPrefix,
	} {
		if strings.HasPrefix(path, prefix) || path == strings.TrimSuffix(prefix, "/") {
			return windowsRouteReserved
		}
	}
	return windowsRouteOther
}
