# WinUI installer: what is ready

The separate [WinUI project](../../deploy/windows-winui/Tracebolt.Setup/) is an
interactive **design preview**. Its four screens use sample data: choose a
sample, review it, preview progress, see the result. It does not import a real
bootstrap, request elevation, connect to a manager, install a service, or change
installation state. Its progress and result are **not** installation evidence.
It runs as the invoking account; `asInvoker` is not an application sandbox.

The [Windows build](../../.github/workflows/windows-winui-preview.yml) targets
x64 and ARM64. Compiling the UI does not mean that it launched on either
architecture. No signed release, desktop acceptance or replacement of the Go
installer follows from this preview. The [non-renewable enrollment correction
(#302)](https://github.com/storminator89/Tracebolt/pull/302) is a separate
backend change. This UI does not exercise it.

## The boundary to keep

| Concern | Existing owner | Requirement for a replacement |
| --- | --- | --- |
| Launch and payload | [PE resource policy](../../deploy/windows-setup/pe_resources.py), [setup entry point](../../cmd/windows-service/entry_setup_windows.go) | Current Setup is a no-argument `requireAdministrator` image; the embedded service image and public manifest are validated before use. A digest validates content, not publisher identity. |
| Selection and consent | [UI state machine](../../internal/windowssetupui/ui.go), [Windows file handling](../../internal/windowssetupui/bootstrap_windows.go) | Use the bounded, protected local-file reader and public bootstrap parser. Review the same immutable bytes that will be applied. Show full origins and trust fingerprints before consent; full disclosures stay available. Reset approvals when navigating back or changing selection. |
| Apply | [setup coordinator](../../cmd/windows-service/setup_wizard.go), [Windows hooks](../../cmd/windows-service/entry_setup_windows.go) | Validate package and fresh-host state, then check compatibility with the selected manager. Only after explicit consent and these checks may provisioning begin. No runtime executable download or second installation engine. |
| Enrollment | [client](../../internal/enrollmentclient/client.go), [claim protocol](../../internal/enrollmentclient/protocol.go), [protected Windows store](../../internal/enrollmentclient/storage_windows.go) | The automatic TLS export takes the tokenless path; the manual invitation remains hidden local console input. Do not collect secrets in XAML, logs, arguments or IPC. Keep non-renewable and renewable schemas distinct. The manager still approves the exact device. |
| Completion and removal | [fresh install](../../cmd/windows-service/read_setup.go), [receipt-owned removal](../../cmd/windows-service/setup_wizard.go) | Service starts disabled; activation and all selected identity-bound grants precede automatic startup and the Start request. Neither Start nor a finished progress bar proves reporting. Removal is a separate confirmed operation and retains private state. |

### Proposed integration, not implemented

1. **Extract a UI-independent Go setup session first.** Keep the same parser,
   file reader, immutable selection, consent/reset rules, one-shot transition,
   narrow hooks and package verification. Have the existing native wizard use
   that session unchanged; validate its current cancellation, lease and
   post-mutation outcomes before introducing a second presenter.
2. **Use the new presenter inside the trusted setup boundary.** Prefer a
   narrow in-process adapter to the session. It should expose only reviewed
   public view data, explicit user decisions, sanitized operation events and a
   terminal result. No generic command, user-selected helper, service
   management API, socket, or privileged background host is necessary. Do not
   translate a checkbox in an unelevated process into permission to apply.
3. **Resolve deployment before elevating anything.** The preview's self-contained
   publish folder is not a production elevation boundary. Define and review how
   the exact host, WinUI runtime/dependencies and backend are packaged and
   verified together, including native module load locations and both supported
   architectures. Do not turn the sample's writable publish folder into an
   elevated launcher or rely on a hash displayed by that same folder. Keep the
   original installer as the real path until the replacement passes acceptance;
   do not silently run it from the sample.

For a real run, the Go session, not a timer, determines progress. A canceled
picker is not an error. Cancel/close before Apply must leave installation state
untouched. After staging begins, request cooperative cancellation, wait for the
worker, and preserve receipts and identity even on failure. Pending approval,
activation, Start requested, reporting confirmed, canceled, and unknown are
different outcomes. No implicit retry, rollback, identity regeneration or
manager approval. Diagnostics should identify the verified stage without
exposing paths, tokens, or private identity material.

## Acceptance before switching the default

These are **gates**, not passing test results. Use fresh, explicitly approved
disposable fixtures for machine-changing cases; do not retry over retained
state. See the [existing Windows desktop matrix](../windows11-acceptance-matrix.md)
for evidence requirements and the [release guide](../windows-setup-release.md)
for provenance.

| Gate | Evidence required |
| --- | --- |
| Build and provenance | Independently identify the exact UI, engine, service payload and dependencies on x64 and ARM64; verify manifest, architecture, origin and release policy. No signing or release by a preview job. |
| Desktop interaction | Run the exact native build on supported Windows desktop/architecture configurations. Check small work areas, per-monitor DPI, light/dark/high contrast, keyboard and screen reader, focus after navigation, and resizing while working. No screenshots or executions are implied by CI compilation. |
| UAC and input | Administrator consent, standard user with different administrator credentials, decline and policy block. Confirm the protected local JSON reader, cancellation and wrong-profile Downloads behavior; no state changes on refusal. |
| Consent and trust | All grants initially unchecked; Back/reselection clears them. Confirm independent comparison of full origins and fingerprints, data and identity disclosures, separate HTTP-test risk if offered, and separate renewable consent if offered. No HTTPS downgrade. |
| Real enrollment | Separately cover automatic TLS with no token prompt and the manual hidden-input case, known-incompatible manager, pending/denied/expired requests and successful activation. Non-renewable never probes renewal-only files; renewable behavior remains intact. |
| Interruption and ownership | Before/after first durable mutation, cancellation, session end and close while busy. Verify actual service/receipt state; preserve any partial state and show no automatic retry. Test existing installation refusal and separately confirmed receipt-owned removal. |
| Operational success | Verify the scoped LocalService identity and configuration, and advancing authenticated reports at the manager. Test reboot-before-sign-in separately. Never infer these from Start requested or from an animated result. |
