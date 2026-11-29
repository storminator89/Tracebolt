// enroll-agent is the Linux/macOS guided enrollment client. It never installs a service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"localrmm/internal/agentidentity"
	"localrmm/internal/enrollmentclient"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("enroll-agent", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	inventory := f.Bool("macos-read-inventory", false, "Select fresh macOS inventory; requires separate typed local approval before private state or keys")
	bootstrap := f.String("bootstrap", "", "Absolute public bootstrap JSON path")
	localContainer := f.String("local-pairing-container", "", "Pair through an explicitly enabled private socket in this local Docker container")
	managedMetadata := f.Bool("ack-managed-metadata", false, "Select fresh complete Linux inventory and acknowledge its operational and package metadata over HTTP (local pairing only)")
	state := f.String("state-directory", "", "Absolute dedicated private enrollment directory")
	automaticRenewal := f.Bool("automatic-certificate-renewal", false, enrollmentclient.AutomaticRenewalPrivacy)
	insecure := f.Bool("insecure-http-test", false, "Acknowledge visible invitations and unauthenticated HTTP test responses")
	claimOnly := f.Bool("claim-only", false, "Save a committed pending claim for an explicitly selected pending-service installation")
	validateService := f.Bool("validate-service", false, "Read-only validation of existing service-bound enrollment; no network or initialization")
	serviceIdentity := f.String("service-identity", "", "Expected numeric service UID:GID for offline service validation")
	timeout := f.Duration("timeout", 15*time.Minute, "Approval timeout, at most 30m")
	if f.Parse(args) != nil || f.NArg() != 0 || (*bootstrap == "") == (*localContainer == "") || *state == "" {
		fmt.Fprintln(errOut, "Usage: enroll-agent (--bootstrap ABS_PATH | --local-pairing-container NAME) --state-directory ABS_PATH [--automatic-certificate-renewal] [--insecure-http-test] [--timeout 15m]. Automatic bootstrap registers without a token; optional invitation input is hidden; there is no invitation argument, environment or stdin mode.")
		return 2
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		fmt.Fprintln(errOut, "Guided enrollment requires Linux or macOS.")
		return 2
	}
	if *inventory && (runtime.GOOS != "darwin" || *claimOnly || *validateService || *insecure || *serviceIdentity != "") {
		fmt.Fprintln(errOut, "Fresh macOS inventory requires a distinct TLS bootstrap and foreground local approval.")
		return 2
	}
	if runtime.GOOS == "darwin" && os.Geteuid() <= 0 {
		fmt.Fprintln(errOut, "Run macOS enrollment as the intended nonroot reporting identity. No private state was opened.")
		return 2
	}
	if runtime.GOOS == "darwin" && (*claimOnly || *validateService || *serviceIdentity != "") {
		fmt.Fprintln(errOut, "macOS requires foreground enrollment before separately approved launchd setup.")
		return 2
	}
	if *validateService && (*automaticRenewal || *claimOnly || *timeout != 15*time.Minute || !agentidentity.Validate(*serviceIdentity)) || !*validateService && *serviceIdentity != "" {
		fmt.Fprintln(errOut, "Service validation identity or flags rejected before private-state access.")
		return 2
	}
	if *managedMetadata && *localContainer == "" {
		fmt.Fprintln(errOut, "Managed metadata acknowledgement requires local pairing.")
		return 2
	}
	if *localContainer != "" {
		if runtime.GOOS != "linux" || !*insecure || *claimOnly || *validateService || *inventory || *automaticRenewal {
			fmt.Fprintln(errOut, "Local pairing requires Linux and explicit HTTP-test acknowledgement.")
			return 2
		}
		result, err := enrollmentclient.RunLocalPairing(ctx, *localContainer, *managedMetadata, enrollmentclient.Options{
			StateDirectory: *state, InsecureHTTPAcknowledged: true, Timeout: *timeout,
			Display: func(display enrollmentclient.TrustDisplay) error {
				if _, err := fmt.Fprintf(out, "Pairing this Linux device with %s (%s). Reports are unencrypted.\n", display.EnrollmentOrigin, display.CollectionProfile); err != nil {
					return err
				}
				if display.CollectionPrivacy != "" {
					_, err := fmt.Fprintln(out, display.CollectionPrivacy)
					return err
				}
				return nil
			},
			Notify: func(progress enrollmentclient.Progress) error {
				if progress.Phase == "pending_approval" {
					_, err := fmt.Fprintln(out, "Select this locally paired device in the signed-in dashboard to add it.")
					return err
				}
				return nil
			},
		})
		if err != nil {
			fmt.Fprintln(errOut, "Local pairing could not finish:", err)
			return 1
		}
		fmt.Fprintf(out, "Start reporting with: lan-agent --config %s --foreground\n", shellQuote(result.ConfigPath))
		return 0
	}
	b, e := enrollmentclient.LoadBootstrap(*bootstrap)
	if e != nil {
		fmt.Fprintln(errOut, "Public bootstrap rejected. Obtain the exact trusted bootstrap from your manager.")
		return 2
	}
	if *validateService {
		if _, e := enrollmentclient.InspectService(b, *state, *insecure); e != nil {
			fmt.Fprintln(errOut, "Retained service enrollment is invalid or stopped; preserve all state.")
			return 2
		}
		fmt.Fprintln(out, "Retained service enrollment validated locally; no network, collection or initialization performed.")
		return 0
	}
	if *inventory != (b.CollectionProfile == "macos-read-inventory-v1") {
		fmt.Fprintln(errOut, "Expanded macOS inventory needs its explicit fresh selection and matching bootstrap.")
		return 2
	}
	enroll := enrollmentclient.Run
	var approve func(string) (bool, error)
	if *inventory {
		enroll = enrollmentclient.RunFreshMacOSInventory
		approve = func(disclosure string) (bool, error) {
			if _, e := fmt.Fprintln(out, "MACOS INVENTORY PRIVACY: "+disclosure); e != nil {
				return false, e
			}
			answer, e := readInventoryApproval(ctx, func() error {
				_, e := fmt.Fprint(errOut, "Type ALLOW MACOS INVENTORY to approve this fresh scope (hidden; empty cancels): ")
				return e
			})
			defer clear(answer)
			fmt.Fprintln(errOut)
			return string(answer) == "ALLOW MACOS INVENTORY", e
		}
	}
	lastPhase := ""
	result, e := enroll(ctx, b, enrollmentclient.Options{ApproveMacOSInventory: approve, AutomaticRenewalAcknowledged: *automaticRenewal, ClaimOnly: *claimOnly, StateDirectory: *state, InsecureHTTPAcknowledged: *insecure, Timeout: *timeout, Display: func(d enrollmentclient.TrustDisplay) error {
		if _, e := fmt.Fprintf(out, "Manager: %s\nProfile: %s\nEnrollment destination: %s\nAgent destination: %s\nCollection: %s\nInvitation: %s\n", d.ManagerInstanceID, d.Profile, d.EnrollmentOrigin, d.AgentOrigin, d.CollectionProfile, d.InvitationID); e != nil {
			return e
		}
		if d.CollectionPrivacy != "" {
			if _, e := fmt.Fprintln(out, "COLLECTION PRIVACY: "+d.CollectionPrivacy); e != nil {
				return e
			}
		}
		for _, fp := range d.ServerCAFingerprints {
			if _, e := fmt.Fprintf(out, "Server CA certificate SHA-256: %s\n", fp); e != nil {
				return e
			}
		}
		if _, e := fmt.Fprintf(out, "Issuer root certificate SHA-256: %s\nIssuer certificate SHA-256: %s\nLocal device SPKI SHA-256: %s\nLocal 128-bit comparison: %s\nCompare the complete local fingerprint and comparison value in the manager before approval.\n", d.IssuerRootFingerprint, d.IssuerFingerprint, d.KeyFingerprint, d.ComparisonCode); e != nil {
			return e
		}
		if d.HTTPTest {
			_, e := fmt.Fprintln(out, "WARNING: UNENCRYPTED HTTP TEST. Invitations and reports are visible. The manager and activation responses are NOT authenticated. Use disposable test material.")
			return e
		}
		return nil
	}, Secret: func(c context.Context) ([]byte, error) {
		secret, e := readInvitation(c, func() error {
			_, e := fmt.Fprint(errOut, "Verify the destinations and public trust above, then enter the invitation (hidden): ")
			return e
		})
		_, w := fmt.Fprintln(errOut)
		if e != nil {
			return nil, e
		}
		if w != nil {
			clear(secret)
			return nil, w
		}
		return secret, nil
	}, Notify: func(p enrollmentclient.Progress) error {
		if p.Phase == lastPhase {
			return nil
		}
		lastPhase = p.Phase
		text := ""
		switch p.Phase {
		case "pending_approval":
			text = "Waiting for approval in the manager. The key and operation are saved for safe resume."
		case "reconciling":
			text = "Checking the saved operation after an uncertain response."
		case "ready":
			text = "Enrollment handoff is ready."
		}
		_, e := fmt.Fprintln(out, text)
		return e
	}})
	if e != nil {
		if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
			fmt.Fprintln(errOut, "Enrollment stopped. Keep the same bootstrap and state directory to resume; no key or state was reset.")
			return 1
		}
		// All package errors are fixed safe messages. Never print raw OS, response,
		// HTTP-provider, callback, path, proof, invitation or private-key values.
		text := "Enrollment could not finish. Keep the same private state and retry after checking the manager."
		switch {
		case errors.Is(e, enrollmentclient.ErrState):
			text = "Private enrollment state rejected. Preserve it for inspection; no cleanup or reset was performed."
		case errors.Is(e, enrollmentclient.ErrLocked):
			text = "Another enrollment process holds this state directory."
		case errors.Is(e, enrollmentclient.ErrTerminal):
			text = "The enrollment was canceled, rejected, revoked or expired. Preserve the local state; request a new authorized enrollment separately."
		case errors.Is(e, enrollmentclient.ErrInvitation):
			if b.Profile == "tls" {
				text = "Invitation rejected. Keep the same bootstrap and state directory, check the invitation, and rerun. A different invitation is accepted only after an authenticated definite rejection and status reconciliation."
			} else {
				text = "HTTP-test invitation rejected or different from the saved claim. Preserve this state. A wrong invitation may require the operator to cancel it and provide a new invitation for a NEW state directory."
			}
		case errors.Is(e, enrollmentclient.ErrBootstrap):
			text = "Bootstrap, flags or HTTP-test acknowledgement rejected."
		case errors.Is(e, enrollmentclient.ErrResponse):
			text = "Manager response did not match the locally bound enrollment contract."
		case errors.Is(e, enrollmentclient.ErrInput):
			text = "Hidden invitation input or output failed. Use a local terminal; no stdin or environment handoff is supported."
		}
		fmt.Fprintln(errOut, text)
		return 1
	}
	if result.Pending {
		if !result.ServerAuthenticated {
			fmt.Fprintln(out, "WARNING: HTTP-test commitment was reported by an unauthenticated manager.")
		}
		fmt.Fprintln(out, "Committed enrollment is saved for the selected pending-service installer. Approval, activation and reporting have not been established by this command.")
		return 0
	}
	if !result.ServerAuthenticated {
		fmt.Fprintln(out, "WARNING: HTTP-test activation was reported by an unauthenticated manager. This is not verified server activation.")
	}
	command := "lan-agent"
	if runtime.GOOS == "darwin" {
		command = "macos-agent"
	}
	if _, e = fmt.Fprintf(out, "To start regular read-only reporting in the foreground:\n%s --config %s --foreground\nNo service was installed. Stopping this command stops reporting.\n", command, shellQuote(result.ConfigPath)); e != nil {
		return 1
	}
	return 0
}
func shellQuote(s string) string {
	r := "'"
	for _, c := range s {
		if c == '\'' {
			r += "'\"'\"'"
		} else {
			r += string(c)
		}
	}
	return r + "'"
}
