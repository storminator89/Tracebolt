//go:build windows && tracebolt_setup && !tracebolt_winui

package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
	"localrmm/internal/windowssetupui"
)

func main() {
	// No command-line state, invitation, silent install or automatic apply surface.
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	config, hooks, err := prepareSetupWizard()
	if err != nil {
		// A broken build is never an invitation to download or install another PE.
		setupWizardAlert("This Setup package is incomplete or corrupt. Obtain the reviewed Setup.exe and verify its release provenance. Nothing was installed.")
		os.Exit(2)
	}
	if windowssetupui.Run(config, hooks) != nil {
		os.Exit(1)
	}
}

func setupWizardAlert(message string) {
	text, _ := windows.UTF16PtrFromString(message)
	title, _ := windows.UTF16PtrFromString("Tracebolt Setup")
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x10)
}
