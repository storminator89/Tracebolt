// lan-manager is a separate, explicitly configured single-environment pilot.
// The localhost development manager is never promoted to a LAN listener.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"localrmm/internal/alarmdelivery"
	"localrmm/internal/applicationcheck"
	"localrmm/internal/enrollmentconfig"
	"localrmm/internal/lanstore"
	"localrmm/internal/packagecontroller"
)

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
	if err := runManager(ctx, material, enrollment, alarms, checks, *localPairing); err != nil {
		if errors.Is(err, packagecontroller.ErrSessionClose) {
			log.Fatal("Tracebolt native package update session did not close cleanly; keep package writers stopped and inspect protected state")
		}
		log.Fatal("Tracebolt LAN manager failed closed")
	}
}
