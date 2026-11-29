# Windows 11 x64: installation acceptance

**Pending.** No native Windows 11 installation or reboot result is recorded here. The unsigned [preview.3 release guide](https://github.com/storminator89/Tracebolt/releases/download/v0.1.0-windows-preview.3/windows-prerelease-install.md) applies only to its exact bytes. Three packaged GUI cases passed on Server 2025 x64 with a loopback TLS fixture: install/service removal, hidden-input cancellation and pending transport interruption. They do not establish Windows 11 support, interactive elevation, a real Linux manager, provider coverage, repair/upgrade or startup after reboot. Later branch changes are not in the release. See [Windows status](windows-status.md) for current scope.

[Setup's manifest](../deploy/windows-setup/pe_resources.py) requests administrator elevation; [the native wizard](../internal/windowssetupui/ui_windows.go) requires Per-Monitor V2 DPI APIs. The [service](../internal/windowsservice/service.go) uses a restricted service identity. These are not evidence that a Windows 11 machine allows launch or that its service can read a given provider. Do not relax Server-only test-controller target checks to claim desktop coverage.

## Before a native run

- Use separately approved disposable Windows 11 x64 VMs and an isolated, matching Linux manager with synthetic test accounts/data. Record Windows edition, build/patch, architecture, test case, UTC times and manager source. Synchronize clocks; set an observation deadline before starting. One edition/build is not certification for others.
- Identify **release or candidate**, never a mixture. For preview.3 pin source `992b8d8c9d9693a97bd63301a3c147e1b2681357`, tree `7ceb44dd5bd8a10cfb6aee9b90120df43f4b110c`. Verify the original Setup and service EXEs against `setup-package-amd64.json`, `build-manifest.json`, `source-inputs.json`, `SHA256SUMS`, and the release manifest and native subset per the [artifact checklist](windows-prerelease-install.md#verify-the-exact-release-before-running-anything). For a candidate, pin its own commit/tree, matching manager and original Setup/service SHA-256 values. Mismatch or missing provenance: do not launch.
- Use an independently fresh endpoint and invitation for each positive case. Obtain approval for service installation, identity/grants and reboot. A human handles UAC, hidden invitation entry and independent public trust comparison. Do not record credentials, invitations, bootstrap contents, keys, protected receipts/ledgers or raw telemetry.

For the published binaries the filenames are `Tracebolt-v0.0.0-setup-candidate-windows-amd64-Setup.exe` and `tracebolt-v0.0.0-setup-candidate-windows-amd64-service.exe`. At the installed endpoint the service file is `C:\Program Files\Tracebolt\tracebolt-windows-service.exe`.

## Installation gates

### Installer appearance and keyboard (candidate only; pending)

- At launch, verify the compact three-step window at 100%, 150% and 200% scaling, including a small work area or switching monitors. The title, **Choose file**, file status and **Review** should be visible without scrolling; **Remove service** must remain secondary.
- In a Windows contrast theme, verify text, surfaces, focus and buttons remain distinct. Use Tab and Shift+Tab to reach **Package details**, file selection, all approval checkboxes and navigation. Closing details must leave the selected file and any approvals unchanged.
- Verify the full manager ID, both origins and all trust fingerprints remain readable before approval. Verify all approvals start unchecked, including any transport or renewal approval, and that **Back** clears them. This is a separate visual and accessibility check, not evidence of an installation or reboot.

### Keep the two prompts separate

Windows can ask for **consent** from an administrator or **credentials** from a standard user, depending on policy. Setup uses `requireAdministrator` with `uiAccess="false"`; it does not implement its own credential prompt. The installer starts only if Windows allows it. The later invitation input and scope acknowledgements belong to Tracebolt, not Windows UAC. See [Microsoft's UAC behavior](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works) and [policy options](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration).

- Start from Explorer in the intended account, not from an already elevated terminal. For a refused or canceled elevation, record whether the wizard ever opened; check for installation side effects separately using the read-only observer. Don't enter Windows credentials in Tracebolt or record them in screenshots.
- After elevation with credentials from a different account, check the selected file by its contents and the displayed trust summary, not by the label **Downloads**. If the intended file is not readable, use the shared **public-file-only** test in case B rather than weakening access controls.
- Record publisher or application-control blocking separately from UAC cancellation. If Windows prevents the wizard from opening, later pages and service startup are **not tested**.

| Case (all pending) | What to do and what counts |
| --- | --- |
| A · Clean, signed in as test administrator | Launch the verified Setup normally, not from an elevated shell. Record the prompt actually shown; on a consent-configured system the same administrator approves. In a separate clean run, decline UAC and verify that no service or installation state was created. Select the public bootstrap, review unchecked scopes and verify trust. Cancel before Install on a separate clean run: no service or installation state should be created. |
| B · Clean, signed in as standard user | Launch normally in that user's session. An authorized human enters **separate test-admin credentials** at the UAC prompt; do not sign in as that administrator first. In a separate clean run, decline UAC and verify no service or installation state was created. The elevated file picker may show a different profile: observe whether the intended public JSON in the standard user's Downloads can be opened by its exact path. If not, record the refusal; use a fresh run with just the public JSON at a known absolute path already readable by both test accounts on a fixed local disk. Confirm the selected file and trust summary, not the folder label. Use an ordinary file, not a share, CD/DVD, link or reparse point. Do not move secrets or loosen ACLs. |
| A and B · After Install | For each case separately, confirm manager compatibility, explicit scopes and exact-device approval. Verify **both** the expected service configuration and at least two advancing, authenticated, newly captured endpoint reports at the matching manager. Record sequence and UTC capture/receipt times plus useful/partial/unavailable baseline source outcomes. Service creation, a Start request or a green connection indicator alone does not pass. |
| Partial setup | On a separate approved staged-cancellation fixture, preserve the last confirmed phase and compare observed service state. `claim-started` is not activation. Do not retry Install, manually start, delete state or mint another identity. If installed state cannot be determined, record **unknown**, not clean. |
| Already installed | On a separate approved VM with a known existing test installation, fresh Setup must refuse before a new install, adoption, reset or regrant. Compare read-only service configuration and original public identity/report continuity before and after. An unexpected change fails the case; do not fix it in place. |

A policy may request credentials even for an administrator, deny elevation to a standard user, or suppress a prompt. Record what happened; do not count an unobserved prompt as passed or change policy to manufacture it. Preview.3 requires manual bootstrap selection; selecting a matching file next to Setup is a [later source convenience](windows-read-admin-setup.md#requirements-are-not-access-results).

### Session-end request during Setup (candidate only; pending)

On a separate disposable fixture approved for session interruption, request a normal sign-out or restart from Windows while Setup has an active operation. Do not force shutdown. If the desktop remains, check that Setup distinguishes the Windows request from a click on **Cancel**, waits for the worker, and shows its actual result. Once **Close** is enabled, the note should say how to request sign-out or restart again. Record what Windows and Setup each did, the last confirmed phase and observed service state. An interrupted or unobserved result does not prove rollback, success or a clean machine. Do not rerun Install. This case does not satisfy the reboot gate below.

A [session-end query](https://learn.microsoft.com/en-us/windows/win32/shutdown/wm-queryendsession) asks whether an application can close; it does not say [whether the session actually ends](https://learn.microsoft.com/en-us/windows/win32/shutdown/wm-endsession).

## Reboot gate: reports **before** sign-in

1. From a successful clean run, retain the two pre-reboot sequences and source/receipt times on the same public test identity. Read-only `sc.exe qc TraceboltWindowsAgent` and `sc.exe query TraceboltWindowsAgent` should show automatic start, LocalService and running. The installed service SHA-256 must match the **service** payload, not the Setup EXE.
2. Reboot the endpoint only, with approval. Use an external VM console to observe a new boot and the sign-in screen; record the UTC boundary. No automatic or interactive user sign-in, remote desktop, relaunch, manual Start or manager restart during observation.
3. At the manager require **two distinct advancing reports from the original identity**, both newly captured after the observed boot and accepted before any sign-in. Record sequences and both capture and receipt times. A delayed pre-boot report, a repeated sequence or a later report after sign-in does not count. If timing/identity cannot be established or the deadline expires, record the observation and leave the gate unproved.

## Classify and stop

| Observation | Result |
| --- | --- |
| SmartScreen, Smart App Control, application control or endpoint protection blocks launch | **Blocked by policy** only if the prompt/event supports it. Note product/action, affected Setup or service, and UTC. Hashes do not confer publisher trust. Do not bypass warnings, turn off protection or add exceptions. |
| UAC declined or elevation refused | **Canceled / elevation denied** as observed; not a crash or a completed install. No credential collection or elevation workaround. |
| Setup fails after staging, or host and inspector disagree | **Partial / unknown**; preserve state. Record only the allowed phase, service query and bounded status. Use [read-only diagnosis](windows-prerelease-install.md#conflicting-service-inspection-and-security-software-isolation); no retry/reset. |
| Service runs but reports are missing/stale | **Reporting not verified**. Record the last accepted sequence/time and observed manager reachability, not success or a guessed root cause. |

Attach one redacted case record: release/candidate pin, both executable hashes, manager revision, OS/build/policy disposition, launch/elevated account **roles only**, service name/start mode/account/state, boundary times, report sequences/capture/receipt times and verdict. Preserve original failures; use a fresh fixture for a separately approved rerun.

**Separate gates:** per-monitor DPI and keyboard behavior, sleep/resume, detailed provider access, optional service/MSI/WUA actions, renewal cutover and uninstall retention each need their own evidence. See [installation](installation.md), [Read admin](windows-read-admin-setup.md) and [Windows status](windows-status.md). Neither a cross-build nor a hosted Windows Server run substitutes for this desktop matrix.
