# Native Windows setup UI candidate

`Run(Config, Hooks) error` uses fixed Win32 controls through `x/sys/windows`,
without WebView, browser navigation, downloads, third-party GUI packages, or a
second installation engine. The caller supplies the embedded service provenance,
complete twenty-one-scope Read admin disclosure and existing coordinator hooks.
Read admin is the only presented fresh profile; it is not an extra opt-in above
a five-scope default. Review starts with seven readable groups and offers full
scope/provider details through an optional details button. The fresh profile explicitly
names manufacturer/model, physical chassis serial from Win32_SystemEnclosure,
BIOS serial metadata, firmware vendor/version/date, and power/battery. Identifying
serial metadata remains explicitly disclosed alongside storage-provider identifiers,
av product names/status, TPM presence/version, complete process snapshot fields,
and the new route prefixes/next hops/indices/metrics/protocol/origin, interface
aliases and exact raw octet/error/discard counters. CPU model/source-labeled
processor counts, installed SMBIOS versus OS-usable RAM, commit current/limit
and remaining capacity, and aggregate pagefile allocated/in-use capacity are
explicitly disclosed. Pagefile names/paths are excluded; this adds no paging-I/O,
thrashing or health verdict and does not change the CPU sampler. Fresh approval uses consent
v14 and outer receipt 12. Historical v1-v13 consent and receipts remain unchanged;
old grants never authorize the independent event-history scope. Bounded historical
headers and selected sensitive messages are disclosed together as a separate
group, and the initially unchecked scope control names the message-content risk.
Counters are not rates or since-boot totals, and the independently captured tables
are not joined. Setup does not query providers or grant new native privileges.

The three pages choose a public bootstrap, review trust and scope, and display
operation status. The selected public file is bounded to 64 KiB; Windows permits
only regular files on fixed or removable local drives and rejects CD/DVD,
network paths and reparse traversal. Copy a public bootstrap from CD/DVD or a
network share to an ordinary local folder before choosing it. If Windows elevation
uses a different administrator account, Downloads may refer to a different
profile. Enter the full local path in the chooser, or place **only the public
JSON** at an already readable local location. Do not weaken permissions. Access
denial, a missing file and a Windows sharing/lock conflict receive distinct, path-free hints.
See Microsoft's [UAC prompt behavior](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
and [profile-separated administrator protection](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/).
Its validated bytes are frozen in memory. Preview must reject private/unknown
bootstrap fields. There
is no invitation control, file, command-line or environment entry route here.

In the current source candidate, Setup checks its own local directory for one
dashboard-named `tracebolt-bootstrap-invite_<32 lowercase hex>.json` file.
It uses the same bounded protected file read and preview as manual selection,
and the filename must match the validated invitation ID. The selected filename
is displayed; all review and consent remains mandatory. Missing, inaccessible,
invalid or multiple candidates leave manual selection available; no newest-file
guess is made. Confirm the selected file belongs to the current invitation.
The published preview.3 does not have this convenience and the new GUI has not
yet passed packaged native acceptance.

A setup builder may supply a validated public bootstrap embedded in the Setup
image. It is previewed by the same hook and shown as embedded configuration;
invalid present input fails closed, and all consent stays unchecked. An embedded
configuration takes precedence over adjacent-file discovery; manual selection
remains available. This is one invitation, not a reusable customer installer.
No secret is embedded. Native packaged UI/enrollment acceptance remains separate.

All four acknowledgements begin unchecked: exact full read scope, service and
automatic-start authority, persistent device identity, and independent comparison
of manager ID, origins and every full public trust digest. Back clears them.
A validated automatic HTTPS configuration uses one Setup window. After Install,
the wizard shows the full public device fingerprint and comparison code in
four-character groups. Both must match the dashboard before manual approval.
An invitation-based configuration still uses the separate hidden-input console.
No existing installation is adopted by this fresh-only wizard.

HTTPS remains the default, with no downgrade or fallback. A validated bootstrap
can explicitly select isolated HTTP-test. Both origins must then use HTTP; mixed
transport is rejected. The complete separate HTTP disclosure is mandatory and
an additional unchecked checkbox acknowledges plaintext invitation, twenty-one-scope
telemetry and forged manager-response risks. The install hook receives `true`
only after this additional approval; TLS always receives `false`. Back and new
input clear the HTTP acknowledgement too.

Only one operation can run in a UI session. Cancel before apply is inert. During
an operation, Cancel, Close and ordinary session shutdown request cancellation
but leave the wizard alive until the hook releases its console and returns.
Neither interruption nor failure permits retries, cleanup, reset or re-enrollment.
Abrupt process termination or forced OS shutdown is outside this UI guarantee;
the coordinator's durable retained-state contract remains authoritative.

Uninstall requires a separate Yes/No confirmation, with No selected by default.
It removes only the owned service and retains files, identity, grants and state;
it cannot revoke the manager identity. The hook must enforce this contract.

Progress is restricted to fixed public text, finite diagnostic codes and the
validated 64/32 hexadecimal device comparison fields for automatic pairing. The UI
does not display raw hook errors, bootstrap contents or invitation input. Its last
public status survives a failure. Run returns finite errors only. A successful
install says that service start was requested; first report and reboot remain
unverified.

The portable tests exercise consent, invalid/replaced inputs, Back, repeated
submit, separate uninstall confirmation, cancellation, stale completion and
retained-state outcomes without SCM, enrollment or native UI execution. Windows
cross-compilation and inert ABI layout tests do not establish native rendering,
keyboard navigation, DPI behavior, console handoff, installation or reboot
acceptance. Those require a separately approved disposable Windows gate.

Native automation contract: window class `TraceboltFreshSetupWizard`; button IDs
1 Next/Install, 2 Cancel/Close, 101 Back, 102 Choose file, 103 Uninstall, and
104/105/106/107 scope/service/identity/trust checkboxes. The HTTP-risk checkbox is
108 and exists only for explicit HTTP-test. Control 109 is the static Read admin
profile label; 110 switches between Scope details and the grouped summary. Neither
grants consent or changes the selected scopes. Display IDs are
200 heading, 201 provenance, 202 note/status, 203 selected file, 204 review and
205 operation status. The standard public-file
dialog title is `Choose public bootstrap only (never the invitation)`. No hidden
test command, preapproved control, invitation argument or bypass is provided.

## Native wizard source map

- [Window lifetime and message dispatch](ui_windows.go): owns the locked OS thread, window class, DPI setup and message pump.
- [Public bootstrap selection](bootstrap_windows.go): selects a manual or adjacent file, checks local file handles and previews the selected bytes.
- [Controls and rendering](controls_windows.go): creates the native pages, sets focus/tab order and shows confirmation dialogs.
- [Commands and worker lifetime](actions_windows.go): routes input and coordinates confirmed operations, cancellation and progress. The portable [flow](ui.go) still owns consent and transition rules.

Win32 structure/reference sources:

- https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-wndclassexw
- https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-msg
- https://learn.microsoft.com/en-us/windows/win32/api/commdlg/ns-commdlg-openfilenamew
- https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/commdlg.h

The SDK header, rather than the documentation's `_MAC`-inclusive rendering,
defines the 152-byte `OPENFILENAMEW` used on supported 64-bit Windows targets.
