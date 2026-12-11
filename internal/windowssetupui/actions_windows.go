//go:build windows

package windowssetupui

import (
	"context"
	"strings"
)

func (w *wizard) command(id int) {
	// Also reject synthetic/queued WM_COMMAND messages for disabled controls.
	// A geometry failure must not permit a hook or consent change through them.
	if w.flow.choosing || w.showingDialog || (!w.layoutOK && id != idCancel) {
		return
	}
	switch id {
	case idProvenance:
		if w.flow.page == pageOperation || w.flow.attempted || w.flow.busy {
			return
		}
		w.dialog("Package details", provenance(w.config), 0)
	case idCancel:
		w.close()
	case idBack:
		if w.flow.back() {
			w.renderOrClose()
			w.focusInput()
		}
	case idChoose:
		w.chooseBootstrap()
	case idDetails:
		if w.flow.toggleDetails() {
			setText(w.content, reviewScreenText(w.config, w.flow.trust, w.flow.readAdmin, w.flow.details))
			label := "Scope &details"
			if w.flow.details {
				label = "Scope &summary"
			}
			setText(w.controls[idDetails], label)
		}
	case idScope, idService, idIdentity, idCompared, idHTTPRisk, idAutomaticRenewal:
		if w.flow.page != pageReview || w.flow.busy || w.flow.attempted {
			return
		}
		w.flow.scope = checked(w.controls[idScope])
		w.flow.service = checked(w.controls[idService])
		w.flow.identity = checked(w.controls[idIdentity])
		w.flow.compared = checked(w.controls[idCompared])
		w.flow.httpAcknowledged = w.flow.trust.HTTPTest && checked(w.controls[idHTTPRisk])
		w.flow.renewalAcknowledged = w.flow.trust.AutomaticRenewal && checked(w.controls[idAutomaticRenewal])
		w.updateActions()
	case idNext:
		if !w.layoutOK {
			return
		}
		if w.flow.page == pageInput {
			if w.flow.next() {
				w.renderOrClose()
				setFocus.Call(w.content)
			}
		} else if w.flow.canInstall() {
			w.start(opInstall, false)
		}
	case idUninstall:
		if w.flow.busy || w.flow.attempted || w.flow.page != pageInput {
			return
		}
		body := "Remove the owned Tracebolt Windows service?\r\n\r\nThis may stop the service and removes its service registration. Installed files, persistent device identity, grants and setup state are retained. It does not revoke the identity in the manager.\r\n\r\nNo files or identity are deleted. A later fresh installation may still be blocked by the retained state. This action is separate from installation consent."
		answer := w.dialog("Confirm service-only uninstall", body, 0x00000004|0x00000030|0x00000100) // YESNO, warning, default No
		if answer == 6 {
			w.start(opUninstall, true)
		}
	}
}

func (w *wizard) start(kind operation, confirmed bool) {
	if !w.layoutOK {
		return
	}
	action := w.flow.resolveAction(w.config, w.hooks, kind)
	if action == nil || !w.flow.begin(kind, confirmed) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel, w.done = cancel, make(chan error, 1)
	w.progress = "Starting the confirmed operation..."
	// Render before starting a privileged operation. UI creation failure is
	// inert, with no hook invocation and no claim that setup was attempted.
	if !w.render() {
		cancel()
		w.flow.complete(ErrUI)
		w.flow.result = ErrUI
		w.close()
		return
	}
	// Timer polling is a completion safety net if PostMessage cannot enqueue an
	// update. Starting it before the hook makes a timer failure nonmutating.
	if timer, _, _ := setTimer.Call(w.window, operationTimer, 250, 0); timer == 0 {
		cancel()
		w.flow.complete(ErrUI)
		w.flow.result = ErrUI
		w.close()
		return
	}
	setFocus.Call(w.controls[idCancel])
	data := append([]byte(nil), w.flow.bootstrap...)
	go func() {
		err := action(ctx, data, w.reportProgress)
		cancel()
		w.done <- err
		postMessage.Call(w.window, wmUpdate, 0, 0)
	}()
}

func (w *wizard) reportProgress(status string) {
	if !publicLine(status, 512) {
		return
	}
	w.progressMu.Lock()
	w.latestProgress = status
	w.progressMu.Unlock()
	postMessage.Call(w.window, wmUpdate, 0, 0)
}

func (w *wizard) receiveUpdates() {
	if !w.flow.busy {
		return
	}
	previous := w.progress
	w.progressMu.Lock()
	latest := w.latestProgress
	w.progressMu.Unlock()
	if latest != "" {
		w.progress = latest
	}
	select {
	case err := <-w.done:
		killTimer.Call(w.window, operationTimer)
		// Receiving completion synchronizes with every earlier progress write.
		// Refresh after that receive so a final diagnostic cannot be lost.
		w.progressMu.Lock()
		latest = w.latestProgress
		w.progressMu.Unlock()
		if latest != "" {
			w.progress = latest
		}
		w.flow.complete(err)
		if err != nil {
			setText(w.heading, "Setup needs attention")
			w.progress += "\r\n\r\n" + interruptedMessage
		} else if w.flow.operation == opInstall {
			setText(w.heading, "Service start requested")
			w.progress += "\r\n\r\n" + installCompleted
		} else {
			setText(w.heading, "Service removed")
			w.progress += "\r\n\r\n" + uninstallCompleted
		}
		setText(w.controls[idCancel], "&Close")
		enable(w.controls[idCancel], true)
		setText(w.note, w.flow.finishedNote())
		setFocus.Call(w.controls[idCancel])
	default:
	}
	// Leave the current selection and scroll position intact during approval.
	if previous != w.progress {
		if w.flow.busy && w.flow.trust.AutomaticPairing {
			if strings.HasPrefix(latest, pairingInstruction) {
				setText(w.heading, "Confirm this PC in Tracebolt")
			} else {
				setText(w.heading, "Connecting this PC")
			}
		}
		setText(w.content, progressText(w.progress))
	}
}

func (w *wizard) close() {
	if w.flow.requestClose() {
		destroyWindow.Call(w.window)
		return
	}
	w.stopWorker()
}

func (w *wizard) stopWorker() {
	w.cancel()
	setText(w.note, w.flow.stoppingNote())
	setText(w.controls[idCancel], "Stopping...")
	enable(w.controls[idCancel], false)
}
