package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"localrmm/internal/alarmdelivery"
	"localrmm/internal/analysis"
	"localrmm/internal/applicationcheck"
	"localrmm/internal/enrollmentconfig"
	"localrmm/internal/enrollmentcrypto"
	"localrmm/internal/lanconfig"
)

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

func runManager(ctx context.Context, m lanconfig.Material, enrollment *enrollmentconfig.Material, alarms alarmdelivery.Config, checks applicationcheck.Config, localPairing bool) (runErr error) {
	p, err := prepareManager(m, enrollment, alarms, checks, localPairing)
	if err != nil {
		return err
	}
	drain := newManagerRequestDrain()
	defer func() {
		if closeErr := drain.CloseAfterDrain(p.close); closeErr != nil && !errors.Is(runErr, closeErr) {
			if runErr == nil {
				runErr = closeErr
			} else {
				runErr = errors.Join(runErr, closeErr)
			}
		}
	}()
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
	type endpoint struct {
		listener net.Listener
		handler  http.Handler
	}
	endpoints := []endpoint{
		{listener: operator, handler: p.operator},
		{listener: agent, handler: p.agent},
	}
	if localPairing {
		if p.localPairing == nil || m.Config.StateDirectory != "/data/state" {
			return errors.New("local pairing requires a supported guided HTTP test Docker manager")
		}
		listener, pairingErr := listenLocalPairing()
		if pairingErr != nil {
			return pairingErr
		}
		defer listener.Close()
		endpoints = append(endpoints, endpoint{listener: listener, handler: p.localPairing})
	}
	// Complete listener setup before allowing any worker to run. On a
	// runtime listener failure, cancel every worker before waiting for HTTP
	// handlers; requests and workers still retain state until they exit.
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancelWorkers()
		workers.Wait()
	}()
	startWorker := func(run func(context.Context)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if workerCtx.Err() == nil {
				run(workerCtx)
			}
		}()
	}
	if p.applicationChecks != nil {
		startWorker(func(checksCtx context.Context) {
			if p.applicationChecks.Run(checksCtx) != nil && checksCtx.Err() == nil {
				log.Print("Application checks are unavailable; inspect authenticated application check status.")
			}
		})
	}
	if p.health != nil {
		startWorker(func(windowsCtx context.Context) {
			p.readiness.windowsHealth.Start()
			defer p.readiness.windowsHealth.Stop()
			_ = p.health.RunWindowsHealthMonitorsObserved(windowsCtx,
				func() {
					log.Print("Windows contact evaluation is unavailable; existing incident history is preserved.")
				},
				func() {
					log.Print("Windows percentage evaluation is unavailable; existing incident history is preserved.")
				}, p.readiness.windowsHealth.Complete)
		})
		startWorker(func(healthCtx context.Context) {
			p.readiness.linuxHealth.Start()
			defer p.readiness.linuxHealth.Stop()
			_ = p.health.RunHealthMonitorObserved(healthCtx, func() {
				log.Print("Health evaluation is unavailable; existing incident history is preserved.")
			}, p.readiness.linuxHealth.Complete)
		})
	}
	if p.alarms != nil {
		startWorker(func(alarmCtx context.Context) {
			_ = p.alarms.Run(alarmCtx, func() { log.Print("External alarm delivery is unavailable; inspect authenticated alarm status.") })
		})
	}
	// Maintenance stops before store closure, including listener/server failures.
	if p.maintenance != nil && p.maintenance.Binding().CollectionProfile == enrollmentcrypto.CollectionProfileComplete {
		startWorker(func(maintenanceCtx context.Context) {
			p.readiness.linuxInventory.Start()
			defer p.readiness.linuxInventory.Stop()
			_ = p.maintenance.RunInventoryMaintenanceObserved(maintenanceCtx, func() {
				log.Print("Complete inventory maintenance is unavailable; retained observations are preserved.")
			}, p.readiness.linuxInventory.Complete)
		})
	}
	if p.windowsMaintenance != nil {
		startWorker(func(maintenanceCtx context.Context) {
			p.readiness.windowsInventory.Start()
			defer p.readiness.windowsInventory.Stop()
			_ = runWindowsEventMaintenanceObserved(maintenanceCtx, p.windowsMaintenance, func() {
				log.Print("Windows inventory/content maintenance is unavailable; retained data remains protected.")
			}, p.readiness.windowsInventory.Complete)
		})
	}
	if p.macosInventoryMaintenance != nil {
		startWorker(func(maintenanceCtx context.Context) {
			p.readiness.macosInventory.Start()
			defer p.readiness.macosInventory.Stop()
			_ = p.macosInventoryMaintenance.RunMacOSInventoryMaintenanceObserved(maintenanceCtx, func() {
				log.Print("macOS inventory maintenance is unavailable; retained data remains protected.")
			}, p.readiness.macosInventory.Complete)
		})
	}
	// Start accepting only after all configured listeners have opened. Use the
	// same server set to stop every ingress, including optional local pairing.
	servers := make([]*http.Server, 0, len(endpoints))
	results := make(chan error, len(endpoints))
	for _, ingress := range endpoints {
		srv := server(drain.Wrap(ingress.handler))
		servers = append(servers, srv)
		go func() { results <- srv.Serve(ingress.listener) }()
	}
	if m.Config.Profile == lanconfig.HTTPTest {
		log.Print("WARNING: UNENCRYPTED LAN TEST. Passwords, sessions and telemetry are exposed. Signed telemetry does not authenticate the server or UI. Use disposable test material.")
	}
	if enrollment != nil {
		log.Print("Tracebolt guided-enrollment LAN pilot started; manual approval is required and no service installation or discovery is performed.")
	} else {
		log.Print("Tracebolt single-environment LAN pilot started with separate operator and agent listeners; manual certificate mode, no discovery or commands.")
	}
	return awaitManagerShutdown(ctx, results, drain, cancelWorkers, func() error {
		return stopManagerHTTP(drain, 5*time.Second, servers...)
	})
}

// Close admission and signal every worker before any blocking shutdown step.
// Keep a non-routine listener error even if HTTP draining also fails.
func awaitManagerShutdown(ctx context.Context, results <-chan error, drain *managerRequestDrain, cancelWorkers context.CancelFunc, drainHTTP func() error) error {
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-results:
	}
	drain.Stop()
	cancelWorkers()
	if serveErr == http.ErrServerClosed {
		serveErr = nil
	}
	stopErr := drainHTTP()
	if serveErr == nil {
		return stopErr
	}
	if stopErr == nil {
		return serveErr
	}
	return errors.Join(serveErr, stopErr)
}
