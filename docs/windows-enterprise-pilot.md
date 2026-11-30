# Windows enterprise pilot acceptance

Use this checklist to decide whether one exact Windows package and manager
configuration may enter an **isolated, approved pilot**. A build, preview,
fixture, or partial pass does not authorize a production rollout. For the
existing evidence and its limits, see [Windows status](windows-status.md).

| Gate | Evidence required before calling it passed |
| --- | --- |
| **Artifact and publisher** | Record the source commit, package architecture, manager build and final file digests. Verify the embedded service against the installer manifest. Verify [Authenticode](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) and the expected publisher for the exact final installer and service. An unsigned development ZIP, a file hash, or source provenance does not replace publisher verification. |
| **Supported Windows and least privilege** | On each Windows build/architecture in the intended support matrix, record the actual account, process integrity and endpoint policy. For WinUI development acceptance, open the package as a standard user and exercise the real profile selection and review; a window showing the elevated-account rejection does not pass. Install and Remove remain disabled in that package. Test the approved production setup flow separately with its normal UAC boundary and limited service identity. |
| **Enrollment and failure recovery** | On a disposable endpoint with the matching, isolated manager, verify enrollment, explicit consent and device approval, first authenticated report and correct dashboard identity. Exercise denied approval, interruption and retry, service start failure and reboot independently. Record what persisted, what did not run and how the operator recovered without replacing trust, bypassing consent or duplicating enrollment. |
| **Lifecycle** | Test setup, ordinary restart and supported removal with the actual package, including resource/identity retention and failure at each transition. If the package is fresh-install-only, verify that it rejects replacement. Unverified upgrade or rollback is a blocker wherever in-place upgrade is required. |
| **Manager recovery** | Use synthetic state and a disconnected restore drill. Prove restore integrity, old-approval/replay rejection and the operator decision path before releasing any restored state to the network. Record measured recovery time and recovery-point age against the pilot's agreed targets. The current [restore quarantine](restore-quarantine.md) denies startup; it does not release or reauthorize a restored manager. |
| **Operations and audit** | Confirm named operator permissions, scope and revocation, usable logs and health indicators, stale/offline states, bounded retries and an escalation runbook. Record failures and skips explicitly. Exclude secrets, raw profiles and private endpoint data from shared evidence. |

For every gate, record **PASS**, **FAIL** or **NOT RUN** with the exact revision,
OS build, architecture, environment, outcome and a link to evidence. Do not
carry a pass between package digests or from an unsigned package to a signed
one. Define fleet scope, ownership, success thresholds and stop conditions
before piloting; do not expand the pilot while any applicable gate is open.

Existing runbooks: [Windows packaging and signing](windows-setup-release.md),
[WinUI development verification](../deploy/windows-winui/functional-development.md),
[installation and operations](installation.md), and
[stopped-writer backup design](backup-capture-architecture.md).
