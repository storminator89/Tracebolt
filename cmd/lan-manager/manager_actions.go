package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"

	"localrmm/internal/actionmanager"
	"localrmm/internal/enrollmentconfig"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/enrollmenttransport"
	"localrmm/internal/lanconfig"
	"localrmm/internal/operatorauth"
	"localrmm/internal/packagecontroller"
	"localrmm/internal/windowsactionmanager"
	"localrmm/internal/windowsmanagedmsimanager"
	"localrmm/internal/windowssoftwarejob"
	"localrmm/internal/windowssoftwaremanager"
	"localrmm/internal/windowsupdatejob"
	"localrmm/internal/windowsupdatemanager"
)

// Action controllers belong to one prepared manager. Record each successful
// acquisition before attaching its policies or ingress so startup failures
// close precisely the same controllers as a successful shutdown.
type managerActions struct {
	actions         *actionmanager.Manager
	windowsActions  *windowsactionmanager.Manager
	windowsUpdates  *windowsupdatejob.Registry
	windowsSoftware *windowssoftwarejob.Registry
	managedMSI      *windowsmanagedmsimanager.Registry
	packageActions  *packagecontroller.Manager
}

type actionDomain struct {
	store   *enrollmentstore.Store
	ingress *enrollmenttransport.Ingress
}

func (a *managerActions) configure(c lanconfig.Config, enrollment *enrollmentconfig.Material, server tls.Certificate, auth *operatorauth.Manager, primary, windows actionDomain) error {
	// Only inspect authority material after the selected controller's own
	// domain and operator checks. Each loader retains its own error contract.
	withTrustKeys := func(keys []ed25519.PublicKey) ([]ed25519.PublicKey, error) {
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, err
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				keys = append(keys, pub)
			}
		}
		return keys, nil
	}
	var e error
	if c.ServiceActionsConfigFile != "" {
		if primary.store == nil || !auth.Named() {
			return actionmanager.ErrConfiguration
		}
		forbidden, e := withTrustKeys([]ed25519.PublicKey{})
		if e != nil {
			return actionmanager.ErrConfiguration
		}
		a.actions, e = actionmanager.Load(context.Background(), primary.store, c.ServiceActionsConfigFile, func(actor string) bool {
			return auth.ActorHasCapability(actor, operatorauth.RestartService)
		}, forbidden...)
		if e != nil {
			return e
		}
		if e = primary.ingress.ConfigureServiceActions(a.actions); e != nil {
			return e
		}
	}

	if c.WindowsServiceActionsConfigFile != "" {
		if windows.store == nil || windows.ingress == nil || !auth.Named() {
			return windowsactionmanager.ErrConfiguration
		}
		forbidden := []ed25519.PublicKey{}
		if a.actions != nil {
			forbidden = append(forbidden, a.actions.PublicKey())
		}
		forbidden, e = withTrustKeys(forbidden)
		if e != nil {
			return windowsactionmanager.ErrConfiguration
		}
		a.windowsActions, e = windowsactionmanager.Load(context.Background(), windows.store, c.WindowsServiceActionsConfigFile, forbidden...)
		if e != nil {
			return e
		}
		if e = windows.ingress.ConfigureWindowsServiceActions(a.windowsActions); e != nil {
			return e
		}
	}
	if c.WindowsUpdateJobsConfigFile != "" {
		if windows.store == nil || windows.ingress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return windowsupdatemanager.ErrConfiguration
		}
		forbidden := []ed25519.PublicKey{}
		if a.actions != nil {
			forbidden = append(forbidden, a.actions.PublicKey())
		}
		if a.windowsActions != nil {
			forbidden = append(forbidden, a.windowsActions.PublicKey())
		}
		forbidden, e = withTrustKeys(forbidden)
		if e != nil {
			return windowsupdatemanager.ErrConfiguration
		}
		a.windowsUpdates, e = windowsupdatemanager.LoadRegistry(context.Background(), windows.store, c.WindowsUpdateJobsConfigFile, forbidden...)
		if e != nil {
			return e
		}
		if e = a.windowsUpdates.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateInstall) }); e != nil {
			return e
		}
		if e = a.windowsUpdates.ConfigureDownloadPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateDownload) }); e != nil {
			return e
		}
		if e = a.windowsUpdates.ConfigureSchedulePolicy(context.Background(), func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateSchedule) }); e != nil {
			return e
		}
		if e = windows.ingress.ConfigureWindowsUpdateRegistry(a.windowsUpdates); e != nil {
			return e
		}
	}
	if c.WindowsSoftwareJobsConfigFile != "" {
		if windows.store == nil || windows.ingress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return windowssoftwaremanager.ErrConfiguration
		}
		forbidden := []ed25519.PublicKey{}
		if a.windowsUpdates != nil {
			forbidden = append(forbidden, a.windowsUpdates.PublicKeys()...)
		}
		if a.actions != nil {
			forbidden = append(forbidden, a.actions.PublicKey())
		}
		if a.windowsActions != nil {
			forbidden = append(forbidden, a.windowsActions.PublicKey())
		}
		forbidden, e = withTrustKeys(forbidden)
		if e != nil {
			return windowssoftwaremanager.ErrConfiguration
		}
		a.windowsSoftware, e = windowssoftwaremanager.LoadRegistry(context.Background(), windows.store, c.WindowsSoftwareJobsConfigFile, forbidden...)
		if e != nil {
			return e
		}
		if e = a.windowsSoftware.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsSoftwareInstall) }); e != nil {
			return e
		}

		if e = windows.ingress.ConfigureWindowsSoftwareRegistry(a.windowsSoftware); e != nil {
			return e
		}
	}

	if c.WindowsManagedMSIConfigFile != "" {
		if windows.store == nil || windows.ingress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return windowsmanagedmsimanager.ErrConfiguration
		}
		forbidden := []ed25519.PublicKey{}
		if a.windowsSoftware != nil {
			forbidden = append(forbidden, a.windowsSoftware.PublicKeys()...)
		}
		if a.windowsUpdates != nil {
			forbidden = append(forbidden, a.windowsUpdates.PublicKeys()...)
		}
		if a.windowsActions != nil {
			forbidden = append(forbidden, a.windowsActions.PublicKey())
		}
		if a.actions != nil {
			forbidden = append(forbidden, a.actions.PublicKey())
		}
		forbidden, e = withTrustKeys(forbidden)
		if e != nil {
			return windowsmanagedmsimanager.ErrConfiguration
		}
		a.managedMSI, e = windowsmanagedmsimanager.LoadRegistry(context.Background(), windows.store, c.WindowsManagedMSIConfigFile, c.StateDirectory, forbidden...)
		if e != nil {
			return e
		}
		if e = a.managedMSI.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSIDeliver) }, func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSIInstall) }); e != nil {
			return e
		}
		if e = a.managedMSI.ConfigureSchedulePolicy(context.Background(), func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSISchedule) }); e != nil {
			return e
		}
		if e = windows.ingress.ConfigureWindowsManagedMSIRegistry(a.managedMSI); e != nil {
			return e
		}
	}
	if c.PackageActionsConfigFile != "" {
		if primary.store == nil || primary.ingress == nil || !auth.Named() {
			return packagecontroller.ErrConfiguration
		}
		forbidden, e := withTrustKeys(a.packageForbiddenKeys())
		if e != nil {
			return packagecontroller.ErrConfiguration
		}
		a.packageActions, e = packagecontroller.Load(context.Background(), c.PackageActionsConfigFile, primary.store.AuthorizePackageDevice, auth.ActorHasCapability, forbidden...)
		if e != nil {
			return e
		}
		if e = primary.ingress.ConfigurePackageActions(a.packageActions); e != nil {
			return e
		}
	}
	return nil
}

// The package signer loads last and must be distinct from every enabled
// command signer. Only public keys cross this startup boundary.
func (a *managerActions) packageForbiddenKeys() []ed25519.PublicKey {
	var forbidden []ed25519.PublicKey
	if a.managedMSI != nil {
		forbidden = append(forbidden, a.managedMSI.PublicKeys()...)
	}
	if a.windowsSoftware != nil {
		forbidden = append(forbidden, a.windowsSoftware.PublicKeys()...)
	}
	if a.windowsUpdates != nil {
		forbidden = append(forbidden, a.windowsUpdates.PublicKeys()...)
	}
	if a.windowsActions != nil {
		forbidden = append(forbidden, a.windowsActions.PublicKey())
	}
	if a.actions != nil {
		forbidden = append(forbidden, a.actions.PublicKey())
	}
	return forbidden
}

func (a *managerActions) close() error {
	packageCloseErr := a.packageActions.Close()
	if a.managedMSI != nil {
		a.managedMSI.Close()
	}
	if a.windowsSoftware != nil {
		a.windowsSoftware.Close()
	}
	if a.windowsUpdates != nil {
		a.windowsUpdates.Close()
	}
	if a.windowsActions != nil {
		a.windowsActions.Close()
	}
	if a.actions != nil {
		a.actions.Close()
	}
	return packageCloseErr
}
