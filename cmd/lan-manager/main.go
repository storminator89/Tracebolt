// lan-manager is a separate, explicitly configured single-environment pilot.
// The localhost development manager is never promoted to a LAN listener.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"localrmm/internal/actionmanager"
	"localrmm/internal/aiconfig"
	"localrmm/internal/alarmdelivery"
	"localrmm/internal/analysis"
	"localrmm/internal/api"
	"localrmm/internal/applicationcheck"
	"localrmm/internal/enrollmentconfig"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/enrollmentservice"
	"localrmm/internal/enrollmentstore"
	"localrmm/internal/enrollmenttransport"
	"localrmm/internal/lanconfig"
	"localrmm/internal/lanstore"
	"localrmm/internal/lantrust"
	"localrmm/internal/linuxcvefeed"
	"localrmm/internal/linuxcveprogress"
	"localrmm/internal/model"
	"localrmm/internal/operatorauth"
	"localrmm/internal/packagecontroller"
	"localrmm/internal/store"
	"localrmm/internal/windowsactionmanager"
	"localrmm/internal/windowsmanagedmsimanager"
	"localrmm/internal/windowssoftwarejob"
	"localrmm/internal/windowssoftwaremanager"
	"localrmm/internal/windowsupdatejob"
	"localrmm/internal/windowsupdatemanager"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type prepared struct {
	readiness *managerReadiness

	operator, agent           http.Handler
	localPairing              http.Handler
	operatorTLS, agentTLS     *tls.Config
	close                     func()
	maintenance               *enrollmentservice.Service
	windowsMaintenance        *enrollmentservice.Service
	macosInventoryMaintenance *enrollmentservice.Service
	health                    *api.Server
	alarms                    *alarmdelivery.Settings
	applicationChecks         *applicationcheck.Settings
}

func prepare(m lanconfig.Material) (*prepared, error) { return prepareWithEnrollment(m, nil) }
func prepareWithEnrollment(m lanconfig.Material, enrollment *enrollmentconfig.Material) (*prepared, error) {
	return prepareWithAlarms(m, enrollment, alarmdelivery.Config{})
}
func prepareWithAlarms(m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config) (*prepared, error) {
	return prepareWithApplicationChecks(m, enrollment, alarms, applicationcheck.Config{})
}
func prepareWithApplicationChecks(m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config, checks applicationcheck.Config) (*prepared, error) {
	return prepareManager(m, enrollment, alarms, checks, false)
}

func prepareManager(m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config, checks applicationcheck.Config, enableLocalPairing bool) (*prepared, error) {
	// Deny before any store opening, schema initialization or authority use.
	if err := lanstore.CheckRestoreQuarantine(m.Config.StateDirectory); err != nil {
		return nil, err
	}
	managerID := ""
	if enrollment != nil {
		managerID = enrollment.StoreConfig().Binding.InstanceID
	}
	if checks.Enabled() && !checks.Matches(managerID, m.Config.OperatorOrigin, m.Config.Profile) {
		return nil, applicationcheck.ErrConfiguration
	}
	if alarms.Enabled() && (enrollment == nil || enrollment.StoreConfig().Binding.CollectionProfile != enrollmentcrypto.CollectionProfileComplete || alarms.Binding().ManagerInstanceID != enrollment.StoreConfig().Binding.InstanceID || alarms.Binding().Profile != m.Config.Profile) {
		return nil, alarmdelivery.ErrInvalid
	}
	c := m.Config
	if e := c.Validate(); e != nil {
		return nil, e
	}
	if enrollment != nil && (!enrollment.ValidFor(c) || (enrollment.StoreConfig().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileWindowsInventory || enrollment.StoreConfig().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileMacOSInventory)) {
		return nil, enrollmentconfig.ErrConfiguration
	}
	if (c.WindowsInventoryEnabled || c.MacOSBasicEnabled || c.MacOSInventoryEnabled) && enrollment == nil {
		return nil, enrollmentconfig.ErrConfiguration
	}
	if enrollment == nil && enrollmentconfig.RejectEnrollmentMode(c.StateDirectory) != nil {
		return nil, enrollmentconfig.ErrConfiguration
	}
	auth, e := operatorauth.New(operatorauth.Config{PasswordHash: m.PasswordHash, Operators: m.Operators})
	if e != nil {
		return nil, e
	}
	writerLease, e := startupManagerWriterLease(c.StateDirectory, lanstore.AcquireManagerWriter)
	if e != nil {
		return nil, e
	}
	leaseHandedOff := false
	defer func() {
		if !leaseHandedOff && writerLease != nil {
			_ = writerLease.Close()
		}
	}()
	if e = lanstore.PrepareProfileDirectory(c.StateDirectory, c.Profile); e != nil {
		return nil, e
	}
	trustStore, e := lanstore.Open(filepath.Join(c.StateDirectory, "agents.db"))
	if e != nil {
		return nil, e
	}
	registry, e := lantrust.NewRegistry(context.Background(), m.ClientCA, trustStore)
	if e != nil {
		trustStore.Close()
		return nil, e
	}
	var actions *actionmanager.Manager
	var windowsActions *windowsactionmanager.Manager
	var windowsUpdates *windowsupdatejob.Registry
	var windowsSoftware *windowssoftwarejob.Registry
	var managedMSI *windowsmanagedmsimanager.Registry
	var packageActions *packagecontroller.Manager
	var enrolledStore *enrollmentstore.Store
	var enrolledService *enrollmentservice.Service
	var enrolledIngress *enrollmenttransport.Ingress
	var macosInventoryStore *enrollmentstore.Store
	var macosInventoryService *enrollmentservice.Service
	var macosInventoryMaintenance *enrollmentservice.Service
	var macosInventoryIngress *enrollmenttransport.Ingress
	var macosStore *enrollmentstore.Store
	var macosService *enrollmentservice.Service
	var macosIngress *enrollmenttransport.Ingress
	var windowsStore *enrollmentstore.Store
	var windowsService *enrollmentservice.Service
	var windowsIngress *enrollmenttransport.Ingress
	fail := func(err error) (*prepared, error) {
		if packageActions != nil {
			packageActions.Close()
		}
		if managedMSI != nil {
			managedMSI.Close()
		}
		if windowsSoftware != nil {
			windowsSoftware.Close()
		}
		if windowsUpdates != nil {
			windowsUpdates.Close()
		}
		if windowsActions != nil {
			windowsActions.Close()
		}
		if actions != nil {
			actions.Close()
		}
		if enrolledStore != nil {
			enrolledStore.Close()
		}
		if windowsService != nil {
			windowsService.CloseWindowsEventContent()
			windowsService.CloseWindowsHistory()
		}
		if windowsStore != nil {
			windowsStore.Close()
		}
		if macosInventoryStore != nil {
			macosInventoryStore.Close()
		}
		if macosStore != nil {
			macosStore.Close()
		}
		trustStore.Close()
		return nil, err
	}
	if enrollment != nil {
		if len(registry.List()) != 0 {
			return fail(enrollmentconfig.ErrConfiguration)
		}
		if e = enrollment.PrepareMode(c.StateDirectory, len(registry.List())); e != nil {
			return fail(e)
		}
		enrolledStore, e = enrollmentstore.Open(filepath.Join(c.StateDirectory, enrollmentconfig.DatabaseFile), enrollment.StoreConfig(), enrollment.Issuer().IssuerDER())
		if e != nil {
			return fail(e)
		}
		if enrolledStore.Config().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
			if e = enrolledStore.InitializeOverview(context.Background()); e != nil {
				return fail(e)
			}
			if e = enrolledStore.InitializeCompleteUpdates(context.Background()); e != nil {
				return fail(e)
			}
		}
		enrolledService, e = enrollmentservice.New(enrolledStore, enrollment.Issuer(), nil)
		if e != nil {
			return fail(e)
		}
		enrolledIngress, e = enrollmenttransport.New(enrolledStore, enrollment.Issuer().IssuerDER(), c.AgentOrigin, enrolledService.JournalCache())
		if e != nil {
			return fail(e)
		}
	}
	if c.MacOSBasicEnabled {
		var err error
		macosStore, err = enrollment.OpenMacOSStore(c.StateDirectory)
		if err != nil {
			return fail(err)
		}
		macosService, err = enrollmentservice.New(macosStore, enrollment.Issuer(), nil)
		if err != nil {
			return fail(err)
		}
		macosIngress, err = enrollmenttransport.New(macosStore, enrollment.Issuer().IssuerDER(), c.AgentOrigin, macosService.JournalCache())
		if err != nil {
			return fail(err)
		}
	}
	if c.MacOSInventoryEnabled {
		var err error
		macosInventoryStore, err = enrollment.OpenMacOSInventoryStore(c.StateDirectory)
		if err != nil {
			return fail(err)
		}
		macosInventoryService, err = enrollmentservice.New(macosInventoryStore, enrollment.Issuer(), nil)
		if err != nil {
			return fail(err)
		}
		macosInventoryMaintenance = macosInventoryService
		macosInventoryIngress, err = enrollmenttransport.New(macosInventoryStore, enrollment.Issuer().IssuerDER(), c.AgentOrigin, macosInventoryService.JournalCache())
		if err != nil {
			return fail(err)
		}
	}
	if !c.MacOSInventoryEnabled && enrollment != nil {
		var err error
		macosInventoryStore, err = enrollment.OpenRetainedMacOSInventoryStore(c.StateDirectory)
		if err != nil {
			return fail(err)
		}
		if macosInventoryStore != nil {
			macosInventoryMaintenance, err = enrollmentservice.New(macosInventoryStore, enrollment.Issuer(), nil)
			if err != nil {
				return fail(err)
			}
		}
	}
	if macosInventoryMaintenance != nil {
		if err := macosInventoryMaintenance.MaintainMacOSInventory(context.Background(), macosInventoryMaintenance.Now().UTC()); err != nil {
			return fail(err)
		}
	}
	if c.WindowsInventoryEnabled {
		cfg, err := enrollment.WindowsStoreConfig()
		if err != nil {
			return fail(err)
		}
		windowsStore, err = enrollmentstore.Open(filepath.Join(c.StateDirectory, enrollmentconfig.WindowsDatabaseFile), cfg, enrollment.Issuer().IssuerDER())
		if err != nil {
			return fail(err)
		}
		windowsService, err = enrollmentservice.New(windowsStore, enrollment.Issuer(), nil)
		if err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsFullServices(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsUserSoftware(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsFullSoftware(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsFullProcesses(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsNetworkContext(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsEventContent(context.Background()); err != nil {
			return fail(err)
		}
		if err = windowsService.InitializeWindowsHistory(context.Background()); err != nil {
			return fail(err)
		}
		windowsIngress, err = enrollmenttransport.New(windowsStore, enrollment.Issuer().IssuerDER(), c.AgentOrigin, windowsService.JournalCache())
		if err != nil {
			return fail(err)
		}
		if err = windowsIngress.ConfigureWindowsEventContent(windowsService.WindowsEventCache()); err != nil {
			return fail(err)
		}
		if err = windowsIngress.ConfigureWindowsHistory(windowsService.WindowsHistoryCache()); err != nil {
			return fail(err)
		}
	}
	if c.ServiceActionsConfigFile != "" {
		if enrolledStore == nil || !auth.Named() {
			return fail(actionmanager.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(actionmanager.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		actions, e = actionmanager.Load(context.Background(), enrolledStore, c.ServiceActionsConfigFile, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = enrolledIngress.ConfigureServiceActions(actions); e != nil {
			return fail(e)
		}
	}

	if c.WindowsServiceActionsConfigFile != "" {
		if windowsStore == nil || windowsIngress == nil || !auth.Named() {
			return fail(windowsactionmanager.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		if actions != nil {
			forbidden = append(forbidden, actions.PublicKey())
		}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(windowsactionmanager.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		windowsActions, e = windowsactionmanager.Load(context.Background(), windowsStore, c.WindowsServiceActionsConfigFile, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = windowsIngress.ConfigureWindowsServiceActions(windowsActions); e != nil {
			return fail(e)
		}
	}
	if c.WindowsUpdateJobsConfigFile != "" {
		if windowsStore == nil || windowsIngress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return fail(windowsupdatemanager.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		if actions != nil {
			forbidden = append(forbidden, actions.PublicKey())
		}
		if windowsActions != nil {
			forbidden = append(forbidden, windowsActions.PublicKey())
		}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(windowsupdatemanager.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		windowsUpdates, e = windowsupdatemanager.LoadRegistry(context.Background(), windowsStore, c.WindowsUpdateJobsConfigFile, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = windowsUpdates.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateInstall) }); e != nil {
			return fail(e)
		}
		if e = windowsUpdates.ConfigureDownloadPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateDownload) }); e != nil {
			return fail(e)
		}
		if e = windowsUpdates.ConfigureSchedulePolicy(context.Background(), func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsUpdateSchedule) }); e != nil {
			return fail(e)
		}
		if e = windowsIngress.ConfigureWindowsUpdateRegistry(windowsUpdates); e != nil {
			return fail(e)
		}
	}
	if c.WindowsSoftwareJobsConfigFile != "" {
		if windowsStore == nil || windowsIngress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return fail(windowssoftwaremanager.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		if windowsUpdates != nil {
			forbidden = append(forbidden, windowsUpdates.PublicKeys()...)
		}
		if actions != nil {
			forbidden = append(forbidden, actions.PublicKey())
		}
		if windowsActions != nil {
			forbidden = append(forbidden, windowsActions.PublicKey())
		}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(windowssoftwaremanager.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		windowsSoftware, e = windowssoftwaremanager.LoadRegistry(context.Background(), windowsStore, c.WindowsSoftwareJobsConfigFile, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = windowsSoftware.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsSoftwareInstall) }); e != nil {
			return fail(e)
		}

		if e = windowsIngress.ConfigureWindowsSoftwareRegistry(windowsSoftware); e != nil {
			return fail(e)
		}
	}

	if c.WindowsManagedMSIConfigFile != "" {
		if windowsStore == nil || windowsIngress == nil || !auth.Named() || c.Profile != lanconfig.TLS {
			return fail(windowsmanagedmsimanager.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		if windowsSoftware != nil {
			forbidden = append(forbidden, windowsSoftware.PublicKeys()...)
		}
		if windowsUpdates != nil {
			forbidden = append(forbidden, windowsUpdates.PublicKeys()...)
		}
		if windowsActions != nil {
			forbidden = append(forbidden, windowsActions.PublicKey())
		}
		if actions != nil {
			forbidden = append(forbidden, actions.PublicKey())
		}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(windowsmanagedmsimanager.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		managedMSI, e = windowsmanagedmsimanager.LoadRegistry(context.Background(), windowsStore, c.WindowsManagedMSIConfigFile, c.StateDirectory, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = managedMSI.ConfigureOperatorPolicy(func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSIDeliver) }, func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSIInstall) }); e != nil {
			return fail(e)
		}
		if e = managedMSI.ConfigureSchedulePolicy(context.Background(), func(actor string) bool { return auth.ActorHasCapability(actor, operatorauth.WindowsManagedMSISchedule) }); e != nil {
			return fail(e)
		}
		if e = windowsIngress.ConfigureWindowsManagedMSIRegistry(managedMSI); e != nil {
			return fail(e)
		}
	}
	if c.PackageActionsConfigFile != "" {
		if enrolledStore == nil || enrolledIngress == nil || !auth.Named() {
			return fail(packagecontroller.ErrConfiguration)
		}
		forbidden := []ed25519.PublicKey{}
		if managedMSI != nil {
			forbidden = append(forbidden, managedMSI.PublicKeys()...)
		}
		if windowsSoftware != nil {
			forbidden = append(forbidden, windowsSoftware.PublicKeys()...)
		}
		if windowsUpdates != nil {
			forbidden = append(forbidden, windowsUpdates.PublicKeys()...)
		}
		if windowsActions != nil {
			forbidden = append(forbidden, windowsActions.PublicKey())
		}
		for _, der := range append([][]byte{enrollment.Issuer().IssuerDER(), enrollment.Issuer().RootDER()}, m.Server.Certificate...) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fail(packagecontroller.ErrConfiguration)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				forbidden = append(forbidden, pub)
			}
		}
		packageActions, e = packagecontroller.Load(context.Background(), c.PackageActionsConfigFile, enrolledStore.AuthorizePackageDevice, auth.ActorHasCapability, forbidden...)
		if e != nil {
			return fail(e)
		}
		if e = enrolledIngress.ConfigurePackageActions(packageActions); e != nil {
			return fail(e)
		}
	}
	var operatorTLS, agentTLS *tls.Config
	if c.Profile == lanconfig.TLS {
		if enrolledIngress != nil {
			agentTLS, e = enrolledIngress.TLSConfig(m.Server)
		} else {
			agentTLS, e = registry.TLSConfig(m.Server)
		}
		if e != nil {
			return fail(e)
		}
		operatorTLS = &tls.Config{Certificates: []tls.Certificate{m.Server}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	}
	appPath := filepath.Join(c.StateDirectory, "operator.db")
	if e = lanstore.ValidateStateFile(appPath); e != nil {
		return fail(e)
	}
	appStore, e := store.Open(appPath)
	if e != nil {
		return fail(e)
	}
	var alarmWorker *alarmdelivery.Settings
	if enrollment != nil && enrollment.StoreConfig().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
		var alarmQueue alarmdelivery.SettingsQueue = appStore
		if windowsService != nil {
			alarmQueue = api.NewWindowsNotificationQueue(appStore, windowsService)
		}
		alarmWorker, e = alarmdelivery.NewSettings(alarmQueue, c.StateDirectory, managerID, c.Profile, alarms)
		if e != nil {
			appStore.Close()
			return fail(e)
		}
	} else if e = appStore.ConfigureAlarms(context.Background(), nil, time.Now().UTC()); e != nil {
		appStore.Close()
		return fail(e)
	}
	var once sync.Once
	var cveCache *linuxcvefeed.Cache
	var cveProgress *linuxcveprogress.Cache
	closeAll := func() {
		once.Do(func() {
			if packageActions != nil {
				packageActions.Close()
			}
			if managedMSI != nil {
				managedMSI.Close()
			}
			if windowsSoftware != nil {
				windowsSoftware.Close()
			}
			if windowsUpdates != nil {
				windowsUpdates.Close()
			}
			if windowsActions != nil {
				windowsActions.Close()
			}
			if actions != nil {
				actions.Close()
			}
			if cveProgress != nil {
				_ = cveProgress.Close()
			}
			if cveCache != nil {
				_ = cveCache.Close()
			}
			appStore.Close()
			if macosInventoryStore != nil {
				macosInventoryStore.Close()
			}
			if macosStore != nil {
				macosStore.Close()
			}
			trustStore.Close()
			if enrolledStore != nil {
				enrolledStore.Close()
			}
			if windowsService != nil {
				windowsService.CloseWindowsEventContent()
				windowsService.CloseWindowsHistory()
			}
			if windowsStore != nil {
				windowsStore.Close()
			}
			// Workers are joined by run before p.close; release only after the
			// final store/controller/session close, never before settlement.
			if writerLease != nil {
				_ = writerLease.Close()
			}
		})
	}
	app, e := api.New(appStore, 8787, c.WebDirectory, model.Device{})
	if e != nil {
		closeAll()
		return nil, e
	}
	// The supervisor exists even for a disabled draft so an explicit browser
	// enable can take effect without restart. Construction never probes targets.
	applicationChecks, e := applicationcheck.NewSettings(c.StateDirectory, managerID, c.OperatorOrigin, c.Profile, checks, appStore)
	if e != nil {
		closeAll()
		return nil, e
	}
	var aiSettings *aiconfig.Settings
	if enrollment != nil && enrollment.StoreConfig().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
		aiSettings, e = aiconfig.New(c.StateDirectory, managerID, c.Profile)
		if e != nil {
			closeAll()
			return nil, e
		}
	}
	readiness := newManagerReadiness(m, enrollment, appStore, trustStore, enrolledStore, windowsStore, macosStore, macosInventoryStore)
	operatorConfig := api.LANOperatorConfig{LocalPairingEnabled: enableLocalPairing, ManagerReadiness: readiness.Snapshot, WindowsManagedMSIRegistry: managedMSI, WindowsSoftwareRegistry: windowsSoftware, WindowsUpdateRegistry: windowsUpdates, WindowsServiceActions: windowsActions, PackageActions: packageActions, AISettings: aiSettings, AlarmSettings: alarmWorker, ApplicationCheckSettings: applicationChecks, ServiceActions: actions, Origin: c.OperatorOrigin, Auth: auth, Registry: registry, InsecureHTTPTest: c.Profile == lanconfig.HTTPTest, Devices: func() ([]model.Device, error) {
		return trustStore.Devices(context.Background(), registry.List(), time.Now().UTC())
	}}
	if enrolledService != nil {
		binding := enrolledService.Binding()
		if binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
			cveCache, e = linuxcvefeed.New(filepath.Join(c.StateDirectory, "security-data"))
			if e != nil {
				closeAll()
				return nil, e
			}
			operatorConfig.CVECache = cveCache
			// Checkpoints are optional derived state, not manager authority.
			// Unsafe/unavailable storage disables CVE reads with an explicit
			// 503; it must not stop unrelated monitoring or fall back to
			// non-durable continuation.
			cveProgress, _ = linuxcveprogress.Open(filepath.Join(c.StateDirectory, "cve-assessments"))
			operatorConfig.CVEProgress = cveProgress
		}
		operatorConfig.Enrollment = enrolledService
		operatorConfig.EnrollmentBootstrap = api.EnrollmentBootstrap{SchemaVersion: "tracebolt.enrollment-bootstrap.v2", ManagerInstanceID: binding.InstanceID, Profile: binding.Profile, EnrollmentOrigin: c.OperatorOrigin, AgentOrigin: c.AgentOrigin, CollectionProfile: binding.CollectionProfile, ServerCAPEM: enrollment.ServerCAPEM(), IssuerRootPEM: enrollment.RootPEM(), IssuerPEM: enrollment.IssuerPEM()}
		if enrolledService.AutomaticRenewal() {
			operatorConfig.EnrollmentBootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.renewable.v1"
			operatorConfig.EnrollmentBootstrap.RenewalPolicy = "same-key-v1"
		}
		operatorConfig.Devices = func() ([]model.Device, error) { return enrolledService.Devices(context.Background(), time.Now().UTC()) }
	}
	if windowsService != nil {
		b := windowsService.Binding()
		operatorConfig.WindowsEnrollment = windowsService
		operatorConfig.WindowsAccountUpdatesEnabled = c.WindowsAccountUpdatesEnabled
		operatorConfig.WindowsEnrollmentBootstrap = api.EnrollmentBootstrap{SchemaVersion: "tracebolt.enrollment-bootstrap.v2", ManagerInstanceID: b.InstanceID, Profile: b.Profile, EnrollmentOrigin: c.OperatorOrigin, AgentOrigin: c.AgentOrigin, CollectionProfile: b.CollectionProfile, ServerCAPEM: enrollment.ServerCAPEM(), IssuerRootPEM: enrollment.RootPEM(), IssuerPEM: enrollment.IssuerPEM()}
		if windowsService.AutomaticRenewal() {
			operatorConfig.WindowsEnrollmentBootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.renewable.v1"
			operatorConfig.WindowsEnrollmentBootstrap.RenewalPolicy = "same-key-v1"
		}
		operatorConfig.Devices = func() ([]model.Device, error) {
			return mergedWindowsDevices(context.Background(), enrolledService, windowsService, time.Now().UTC())
		}
	}
	if macosService != nil {
		b := macosService.Binding()
		operatorConfig.MacOSEnrollment = macosService
		operatorConfig.MacOSEnrollmentBootstrap = api.EnrollmentBootstrap{SchemaVersion: "tracebolt.enrollment-bootstrap.v2", ManagerInstanceID: b.InstanceID, Profile: b.Profile, EnrollmentOrigin: c.OperatorOrigin, AgentOrigin: c.AgentOrigin, CollectionProfile: b.CollectionProfile, ServerCAPEM: enrollment.ServerCAPEM(), IssuerRootPEM: enrollment.RootPEM(), IssuerPEM: enrollment.IssuerPEM()}
		if macosService.AutomaticRenewal() {
			operatorConfig.MacOSEnrollmentBootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.renewable.v1"
			operatorConfig.MacOSEnrollmentBootstrap.RenewalPolicy = "same-key-v1"
		}
		operatorConfig.Devices = func() ([]model.Device, error) {
			return mergedMacOSDevices(context.Background(), enrolledService, windowsService, macosService, time.Now().UTC())
		}
	}
	if macosInventoryService != nil {
		b := macosInventoryService.Binding()
		operatorConfig.MacOSInventoryEnrollment = macosInventoryService
		operatorConfig.MacOSInventoryEnrollmentBootstrap = api.EnrollmentBootstrap{SchemaVersion: "tracebolt.enrollment-bootstrap.v2", ManagerInstanceID: b.InstanceID, Profile: b.Profile, EnrollmentOrigin: c.OperatorOrigin, AgentOrigin: c.AgentOrigin, CollectionProfile: b.CollectionProfile, ServerCAPEM: enrollment.ServerCAPEM(), IssuerRootPEM: enrollment.RootPEM(), IssuerPEM: enrollment.IssuerPEM()}
		if macosInventoryService.AutomaticRenewal() {
			operatorConfig.MacOSInventoryEnrollmentBootstrap.SchemaVersion = "tracebolt.enrollment-bootstrap.renewable.v1"
			operatorConfig.MacOSInventoryEnrollmentBootstrap.RenewalPolicy = "same-key-v1"
		}
		operatorConfig.Devices = func() ([]model.Device, error) {
			return mergedMacOSInventoryDevices(context.Background(), enrolledService, windowsService, macosService, macosInventoryService, time.Now().UTC())
		}
	}
	operator, e := api.NewLANOperatorHandler(app, operatorConfig)
	if e != nil {
		closeAll()
		return nil, e
	}
	var agent http.Handler
	if enrolledIngress != nil {
		agent = enrolledIngress
	} else if c.Profile == lanconfig.TLS {
		agent, e = api.NewLANIngressHandler(registry, trustStore, c.AgentOrigin)
	} else {
		agent, e = api.NewHTTPTestIngressHandler(registry, trustStore, c.AgentOrigin)
	}
	if e != nil {
		closeAll()
		return nil, e
	}
	if windowsIngress != nil {
		agent = withWindowsIngress(agent, windowsIngress)
	}
	agent = withMacOSIngress(agent, macosIngress)
	if macosInventoryIngress != nil {
		agent = withMacOSInventoryIngress(agent, macosInventoryIngress)
	} else {
		agent = withMacOSInventoryIngress(agent, nil)
	}
	leaseHandedOff = true
	localPairing, _ := api.NewLocalPairingHandler(enrolledService, operatorConfig.EnrollmentBootstrap)
	return &prepared{readiness: readiness, operator: operator, agent: agent, localPairing: localPairing, operatorTLS: operatorTLS, agentTLS: agentTLS, close: closeAll, maintenance: enrolledService, windowsMaintenance: windowsService, macosInventoryMaintenance: macosInventoryMaintenance, health: app, alarms: alarmWorker, applicationChecks: applicationChecks}, nil
}

func server(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: analysis.MaxTimeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
}
func run(ctx context.Context, m lanconfig.Material) error { return runWithEnrollment(ctx, m, nil) }
func runWithEnrollment(ctx context.Context, m lanconfig.Material, enrollment *enrollmentconfig.Material) error {
	return runWithAlarms(ctx, m, enrollment, alarmdelivery.Config{})
}
func runWithAlarms(ctx context.Context, m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config) error {
	return runWithApplicationChecks(ctx, m, enrollment, alarms, applicationcheck.Config{})
}
func runWithApplicationChecks(ctx context.Context, m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config, checks applicationcheck.Config) error {
	return runManager(ctx, m, enrollment, alarms, checks, false)
}

func runManager(ctx context.Context, m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config, checks applicationcheck.Config, localPairing bool) error {
	p, err := prepareManager(m, enrollment, alarms, checks, localPairing)
	if err != nil {
		return err
	}
	drain := newManagerRequestDrain()
	defer drain.CloseAfterDrain(p.close)
	operator, err := net.Listen("tcp", m.Config.OperatorListen)
	if err != nil {
		return errors.New("operator listener could not start")
	}
	defer operator.Close()
	agent, err := net.Listen("tcp", m.Config.AgentListen)
	if err != nil {
		return errors.New("agent listener could not start")
	}
	defer agent.Close()
	if p.operatorTLS != nil {
		operator = tls.NewListener(operator, p.operatorTLS)
		agent = tls.NewListener(agent, p.agentTLS)
	}
	if p.applicationChecks != nil {
		checksCtx, stopChecks := context.WithCancel(ctx)
		checksDone := make(chan struct{})
		go func() {
			defer close(checksDone)
			if p.applicationChecks.Run(checksCtx) != nil && checksCtx.Err() == nil {
				log.Print("Application checks are unavailable; inspect authenticated application check status.")
			}
		}()
		// Join the in-memory worker before the prepared manager closes its stores.
		defer func() { stopChecks(); <-checksDone }()
	}
	if p.health != nil {
		windowsCtx, stopWindows := context.WithCancel(ctx)
		windowsDone := make(chan struct{})
		go func() {
			defer close(windowsDone)
			p.readiness.windowsHealth.Start()
			defer p.readiness.windowsHealth.Stop()
			_ = p.health.RunWindowsHealthMonitorsObserved(windowsCtx,
				func() {
					log.Print("Windows contact evaluation is unavailable; existing incident history is preserved.")
				},
				func() {
					log.Print("Windows percentage evaluation is unavailable; existing incident history is preserved.")
				}, p.readiness.windowsHealth.Complete)
		}()
		defer func() { stopWindows(); <-windowsDone }()
		healthCtx, stopHealth := context.WithCancel(ctx)
		healthDone := make(chan struct{})
		go func() {
			defer close(healthDone)
			p.readiness.linuxHealth.Start()
			defer p.readiness.linuxHealth.Stop()
			_ = p.health.RunHealthMonitorObserved(healthCtx, func() {
				log.Print("Health evaluation is unavailable; existing incident history is preserved.")
			}, p.readiness.linuxHealth.Complete)
		}()
		defer func() { stopHealth(); <-healthDone }()
	}
	if p.alarms != nil {
		alarmCtx, stopAlarms := context.WithCancel(ctx)
		alarmDone := make(chan struct{})
		go func() {
			defer close(alarmDone)
			_ = p.alarms.Run(alarmCtx, func() { log.Print("External alarm delivery is unavailable; inspect authenticated alarm status.") })
		}()
		defer func() { stopAlarms(); <-alarmDone }()
	}
	// Maintenance stops before store closure, including listener/server failures.
	if p.maintenance != nil && p.maintenance.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
		maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
		maintenanceDone := make(chan struct{})
		go func() {
			defer close(maintenanceDone)
			p.readiness.linuxInventory.Start()
			defer p.readiness.linuxInventory.Stop()
			_ = p.maintenance.RunInventoryMaintenanceObserved(maintenanceCtx, func() {
				log.Print("Complete inventory maintenance is unavailable; retained observations are preserved.")
			}, p.readiness.linuxInventory.Complete)
		}()
		defer func() { stopMaintenance(); <-maintenanceDone }()
	}
	if p.windowsMaintenance != nil {
		maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
		maintenanceDone := make(chan struct{})
		go func() {
			defer close(maintenanceDone)
			p.readiness.windowsInventory.Start()
			defer p.readiness.windowsInventory.Stop()
			_ = runWindowsEventMaintenanceObserved(maintenanceCtx, p.windowsMaintenance, func() {
				log.Print("Windows inventory/content maintenance is unavailable; retained data remains protected.")
			}, p.readiness.windowsInventory.Complete)
		}()
		defer func() { stopMaintenance(); <-maintenanceDone }()
	}
	if p.macosInventoryMaintenance != nil {
		maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
		maintenanceDone := make(chan struct{})
		go func() {
			defer close(maintenanceDone)
			p.readiness.macosInventory.Start()
			defer p.readiness.macosInventory.Stop()
			_ = p.macosInventoryMaintenance.RunMacOSInventoryMaintenanceObserved(maintenanceCtx, func() {
				log.Print("macOS inventory maintenance is unavailable; retained data remains protected.")
			}, p.readiness.macosInventory.Complete)
		}()
		defer func() { stopMaintenance(); <-maintenanceDone }()
	}
	operators, agents := server(drain.Wrap(p.operator)), server(drain.Wrap(p.agent))
	results := make(chan error, 3)
	if localPairing {
		if p.localPairing == nil || m.Config.StateDirectory != "/data/state" {
			return errors.New("local pairing requires a supported guided HTTP test Docker manager")
		}
		listener, pairingErr := listenLocalPairing()
		if pairingErr != nil {
			return pairingErr
		}
		pairing := server(drain.Wrap(p.localPairing))
		defer listener.Close()
		defer pairing.Close()
		go func() { results <- pairing.Serve(listener) }()
	}
	go func() { results <- operators.Serve(operator) }()
	go func() { results <- agents.Serve(agent) }()
	if m.Config.Profile == lanconfig.HTTPTest {
		log.Print("WARNING: UNENCRYPTED LAN TEST. Passwords, sessions and telemetry are exposed. Signed telemetry does not authenticate the server or UI. Use disposable test material.")
	}
	if enrollment != nil {
		log.Print("Tracebolt guided-enrollment LAN pilot started; manual approval is required and no service installation or discovery is performed.")
	} else {
		log.Print("Tracebolt single-environment LAN pilot started with separate operator and agent listeners; manual certificate mode, no discovery or commands.")
	}
	select {
	case <-ctx.Done():
	case err = <-results:
	}
	if shutdownErr := stopManagerHTTP(operators, agents, drain, 5*time.Second); shutdownErr != nil {
		return shutdownErr
	}
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--local-pairing-proxy" {
		if proxyLocalPairing(os.Stdin, os.Stdout) != nil {
			log.Fatal("Tracebolt private pairing channel unavailable")
		}
		return
	}
	localPairing := flag.Bool("local-pairing", false, "Enable a private Docker-local enrollment socket for a supported guided HTTP test")
	path := flag.String("lan-config", "", "Explicit protected LAN profile JSON (required); HTTPS is the default")
	enrollmentPath := flag.String("enrollment-config", "", "Optional protected guided-enrollment v2 profile; requires a dedicated preprovided issuer and empty legacy registry")
	alarmPath := flag.String("alarm-config", "", "Optional protected HTTPS alarm config; overrides browser-managed settings as read-only. Without this flag, saved browser settings apply (initially off).")
	applicationChecksPath := flag.String("application-checks-config", "", "Optional protected manager-origin application check configuration; overrides browser-managed settings as read-only. Without this flag, saved browser settings apply (initially off).")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		log.Fatal("Tracebolt LAN manager requires --lan-config PATH")
	}
	material, err := loadStartupMaterial(*path)
	if err != nil {
		if errors.Is(err, lanstore.ErrRestoreQuarantined) {
			log.Fatal(lanstore.ErrRestoreQuarantined)
		}
		log.Fatal("Tracebolt LAN configuration or restore-quarantine status rejected; keep writers stopped and inspect protected paths/material")
	}
	var enrollment *enrollmentconfig.Material
	if *enrollmentPath != "" {
		loaded, e := enrollmentconfig.Load(*enrollmentPath, material, time.Now().UTC())
		if e != nil {
			log.Fatal("Tracebolt enrollment configuration rejected; verify dedicated issuer custody, profile and bootstrap server trust")
		}
		enrollment = &loaded
	}
	managerID := ""
	if enrollment != nil {
		managerID = enrollment.StoreConfig().Binding.InstanceID
	}
	alarms, e := alarmdelivery.Load(*alarmPath, managerID, material.Config.Profile)
	if e != nil {
		log.Fatal("Tracebolt alarm configuration rejected; verify explicit destination, sharing acknowledgement, identity and protected material")
	}
	checks, e := applicationcheck.Load(*applicationChecksPath, managerID, material.Config.OperatorOrigin, material.Config.Profile)
	if e != nil {
		log.Fatal("Tracebolt application check configuration rejected; verify explicit targets, manager-origin acknowledgement, identity and protected material")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if runManager(ctx, material, enrollment, alarms, checks, *localPairing) != nil {
		log.Fatal("Tracebolt LAN manager failed closed")
	}
}
