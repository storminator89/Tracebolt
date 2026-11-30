package main

import (
	"crypto/tls"
	"testing"

	"localrmm/internal/actionmanager"
	"localrmm/internal/lanconfig"
	"localrmm/internal/packagecontroller"
	"localrmm/internal/windowsactionmanager"
	"localrmm/internal/windowsmanagedmsimanager"
	"localrmm/internal/windowssoftwaremanager"
	"localrmm/internal/windowsupdatemanager"
)

func TestActionControllerSelectionRequiresItsOwnDomain(t *testing.T) {
	// No authority, files or stores: disabled controllers must not inspect
	// them, and each explicitly selected controller fails before opening it.
	for _, tc := range []struct {
		name   string
		config lanconfig.Config
		want   error
	}{
		{"disabled", lanconfig.Config{}, nil},
		{"service", lanconfig.Config{ServiceActionsConfigFile: "unused"}, actionmanager.ErrConfiguration},
		{"windows service", lanconfig.Config{WindowsServiceActionsConfigFile: "unused"}, windowsactionmanager.ErrConfiguration},
		{"windows update", lanconfig.Config{WindowsUpdateJobsConfigFile: "unused"}, windowsupdatemanager.ErrConfiguration},
		{"windows software", lanconfig.Config{WindowsSoftwareJobsConfigFile: "unused"}, windowssoftwaremanager.ErrConfiguration},
		{"managed MSI", lanconfig.Config{WindowsManagedMSIConfigFile: "unused"}, windowsmanagedmsimanager.ErrConfiguration},
		{"package", lanconfig.Config{PackageActionsConfigFile: "unused"}, packagecontroller.ErrConfiguration},
		{"service first", lanconfig.Config{ServiceActionsConfigFile: "unused", PackageActionsConfigFile: "unused"}, actionmanager.ErrConfiguration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var controllers managerActions
			if got := controllers.configure(tc.config, nil, tls.Certificate{}, nil, actionDomain{}, actionDomain{}); got != tc.want {
				t.Fatalf("configure returned %v; want %v", got, tc.want)
			}
			if controllers != (managerActions{}) {
				t.Fatal("acquired controller without its domain")
			}
			controllers.close()
		})
	}
}
