package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"localrmm/internal/aiconfig"
	"localrmm/internal/alarmdelivery"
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
	"localrmm/internal/store"
)

type prepared struct {
	readiness *managerReadiness

	operator, agent           http.Handler
	localPairing              http.Handler
	operatorTLS, agentTLS     *tls.Config
	close                     func() error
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
	var controllers managerActions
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
		if closeErr := controllers.close(); closeErr != nil {
			err = errors.Join(err, closeErr)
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
	primaryDomain := actionDomain{store: enrolledStore, ingress: enrolledIngress}
	windowsDomain := actionDomain{store: windowsStore, ingress: windowsIngress}
	if e = controllers.configure(c, enrollment, m.Server, auth, primaryDomain, windowsDomain); e != nil {
		return fail(e)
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
	var closeErr error
	closeAll := func() error {
		once.Do(func() {
			closeErr = controllers.close()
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
		return closeErr
	}
	failCloseAll := func(err error) (*prepared, error) {
		if cleanupErr := closeAll(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return nil, err
	}
	app, e := api.New(appStore, 8787, c.WebDirectory, model.Device{})
	if e != nil {
		return failCloseAll(e)
	}
	// The supervisor exists even for a disabled draft so an explicit browser
	// enable can take effect without restart. Construction never probes targets.
	applicationChecks, e := applicationcheck.NewSettings(c.StateDirectory, managerID, c.OperatorOrigin, c.Profile, checks, appStore)
	if e != nil {
		return failCloseAll(e)
	}
	var aiSettings *aiconfig.Settings
	if enrollment != nil && enrollment.StoreConfig().Binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
		aiSettings, e = aiconfig.New(c.StateDirectory, managerID, c.Profile)
		if e != nil {
			return failCloseAll(e)
		}
	}
	readiness := newManagerReadiness(m, enrollment, appStore, trustStore, enrolledStore, windowsStore, macosStore, macosInventoryStore)
	operatorConfig := api.LANOperatorConfig{
		LocalPairingEnabled:       enableLocalPairing,
		ManagerReadiness:          readiness.Snapshot,
		WindowsManagedMSIRegistry: controllers.managedMSI,
		WindowsSoftwareRegistry:   controllers.windowsSoftware,
		WindowsUpdateRegistry:     controllers.windowsUpdates,
		WindowsServiceActions:     controllers.windowsActions,
		PackageActions:            controllers.packageActions,
		AISettings:                aiSettings,
		AlarmSettings:             alarmWorker,
		ApplicationCheckSettings:  applicationChecks,
		ServiceActions:            controllers.actions,
		Origin:                    c.OperatorOrigin,
		Auth:                      auth,
		Registry:                  registry,
		InsecureHTTPTest:          c.Profile == lanconfig.HTTPTest,
		Devices: func(ctx context.Context) ([]model.Device, error) {
			return trustStore.Devices(ctx, registry.List(), time.Now().UTC())
		},
	}
	if enrolledService != nil {
		binding := enrolledService.Binding()
		if binding.CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
			cveCache, e = linuxcvefeed.New(filepath.Join(c.StateDirectory, "security-data"))
			if e != nil {
				return failCloseAll(e)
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
		operatorConfig.Devices = func(ctx context.Context) ([]model.Device, error) {
			return enrolledService.Devices(ctx, time.Now().UTC())
		}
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
		operatorConfig.Devices = func(ctx context.Context) ([]model.Device, error) {
			return mergedWindowsDevices(ctx, enrolledService, windowsService, time.Now().UTC())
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
		operatorConfig.Devices = func(ctx context.Context) ([]model.Device, error) {
			return mergedMacOSDevices(ctx, enrolledService, windowsService, macosService, time.Now().UTC())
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
		operatorConfig.Devices = func(ctx context.Context) ([]model.Device, error) {
			return mergedMacOSInventoryDevices(ctx, enrolledService, windowsService, macosService, macosInventoryService, time.Now().UTC())
		}
	}
	operator, e := api.NewLANOperatorHandler(app, operatorConfig)
	if e != nil {
		return failCloseAll(e)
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
		return failCloseAll(e)
	}
	if windowsIngress != nil {
		agent = withWindowsIngress(agent, windowsIngress)
	} else {
		// Reserve Windows-only namespaces even when no Windows authority exists.
		agent = withWindowsIngress(agent, nil)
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
