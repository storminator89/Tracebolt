# Releases and development

The [project overview](README.md) describes current source functionality.
The [Windows status](docs/windows-status.md) and platform roadmaps describe
remaining work. Source changes are not automatically included in published assets.

## Current development

The AI assistant adds local fleet queries, peer comparisons and direct entry
from devices and cases. Operators can review the exact evidence and compare
a diagnosis, a second opinion and data gaps with citations. LAN deployments
also surface Health and journal findings alongside the network review.

Windows inventory now skips malformed provider rows and marks the affected
section as partial. Canceling a capture stops subsequent providers. Large previews
and process generations use incremental byte accounting while preserving row
order, the sender's own process sample, original counts and capture times.
Volume discovery queries capacity only for the first 64 sorted volume IDs.
Rust Basic rejects inconsistent CPU counter deltas.

Windows Setup shows the selected scope summary during review, checks the service
image before staging and honors cancellation before service removal steps.
The dashboard keeps checking for the first Windows report when current data is
unavailable. The Rust installer rejects ambiguous enrollment options and checks
for an existing service before staging. WinUI development packages check the
architecture of the bundled .NET runtime. Linux bootstrap validates public
inputs earlier, and the installer checks for interrupted transactions and
verifies the unit's startup policy after starting it.

Windows Setup checks service creation and destination directory permissions
before writing files. Windows collectors distinguish access denials from
missing data and preserve readable software entries when access is partial.
After a manager denies a Windows inventory read, the dashboard clears the
displayed records and pauses polling until a manual refresh or a change of
device or session.

The device list now offers a board grouped by status. Switching views keeps
the current filters and sort order. A device menu opens individual inventory
sections directly on Windows, Linux and macOS. Optional Windows sources with
no report share one disclosure. Denied and partial results remain visible.

These changes apply to development source. Published packages and their
native acceptance records remain unchanged.

Windows Updates has a private [retained-event review](docs/windows-update-history-review.md)
with title/ID/HRESULT search, exact result/operation filters, inclusive UTC dates
and twenty-row pages. It uses only existing authorized rows, keeps original
source coverage and expiry, and adds no collection, retention, export or action.

A separate default-off [Linux mount-capacity watch](docs/linux-mount-capacity-watch.md)
uses already accepted complete volume generations for one selected non-root local
mount per device. Two advancing samples confirm warnings/recovery; missing data
stays unknown. Private local incident history, seen/stop controls and explicit
retention consent add no endpoint scope, external delivery or remediation.
Existing root Health and maintenance remain unchanged. This is source-only work.

The local development manager has an explicit `--demo-only` mode for
presentations: seven labeled synthetic devices, no host sampling or developer
telemetry, unchanged loopback/CSRF boundaries and rejection of mixed state.
The Windows demo launcher checks the toolchain, builds matching source, starts
a fresh isolated session and verifies readiness before opening the dashboard.
SQLite URI paths now preserve Windows drive letters, separators and escaped
filename characters, allowing the local demo to start on Windows. Mixed-state
validation covers all rows and runs before inserting any synthetic fixtures.
Stopping the launcher terminates only its own manager; existing agent services
and previous sessions are preserved. This is a product demonstration, not a
LAN deployment or native endpoint acceptance.

Complete Linux process/mount views retain their search during explicit refresh,
restart at the first page of the newly checked generation and keep original
observation ages. A bilingual clear-and-refresh action permits recovery when
the retained search cannot be edited because the view is unavailable. Invalid
searches remain local. The independent enrollment test helper now extracts the
same production helper under both LF and Windows CRLF checkouts. Scheduled MSI
UI tests wait for the asynchronous mocked response before asserting its result.

The [fleet-group inventory filter](docs/fleet-groups-health.md#inventory-filter-states)
now distinguishes membership checks, unavailable membership and a missing selected
group from confirmed empty/search results. English/German recovery controls keep
the selection visible and let operators clear only the group filter. Unknown
membership shows an unknown count and admits no rows or CSV export. This is a
dashboard source change; published endpoint packages are unchanged.

Fresh [manual-download/scheduled-install coexistence](docs/windows-selected-update-downloads.md#fresh-manual-download-and-scheduled-install-coexistence)
uses separately acknowledged WUA/MSI installation scheduling under the existing
shared fence. Download remains manual; successful retirement precedes fresh WUA
installation review. Original manual-only profiles remain unchanged. Source
verification does not establish native Windows acceptance or release.

Read-only [fleet machine-software lookup](docs/windows-fleet-software-lookup.md)
finds reported application names/versions in existing complete HKLM generations,
with per-device source/age/coverage and identity-bound detail. No new collection,
selected-user inventory or installation authority is introduced.

Saved MSI worklists can review one shared UTC installation window for multiple
exact devices and one selected catalogue package. Fresh per-device scheduled
authority remains required; sequential approvals retain independent outcomes and
stop on uncertainty. No installation permit follows from merely saving a schedule.
See [scheduled MSI](docs/windows-scheduled-managed-msi.md#saved-fleet-scheduling-for-one-selected-package).

Fresh manager-only [multi-package MSI catalogue](docs/windows-multi-package-msi-catalogue.md):
four retained payloads within one 128 MiB reservation budget, exact custody/device
selection, scoped retirement and bounded per-entry worklists. Existing endpoint
grants and signed wire formats remain unchanged; source verification only.

Fresh Windows Read admin has twenty-one explicitly disclosed scopes. Published
[preview.3](docs/windows-status.md) binds its exact accepted endpoint and matching
manager/frontend source, not the moving development branch. Its bounded native
Setup gate and exact-source full Validate passed. Optional features keep separate
setup, consent and acceptance requirements. New source changes are not
automatically included in that release.

## Published endpoint prereleases

- [Linux v0.1.0-rc.3](https://github.com/storminator89/Tracebolt/releases/tag/v0.1.0-rc.3):
  verified Linux amd64 read-admin download selected by the dashboard.
  [Setup, scope and platform limits](docs/read-admin-onboarding.md).
- [Windows v0.1.0-windows-preview.3](https://github.com/storminator89/Tracebolt/releases/tag/v0.1.0-windows-preview.3):
  unsigned x64 fresh 21-scope Read admin preview; three-case hosted Server 2025
  packaged-Setup subset. [Current source, evidence and limits](docs/windows-status.md).
  [Attached installation guide](https://github.com/storminator89/Tracebolt/releases/download/v0.1.0-windows-preview.3/windows-prerelease-install.md).
- Historical [Windows v0.1.0-windows-preview.2](https://github.com/storminator89/Tracebolt/releases/tag/v0.1.0-windows-preview.2):
  unsigned x64 fresh 21-scope Read admin preview; three-case hosted Server 2025
  packaged-Setup subset. [Attached installation guide](https://github.com/storminator89/Tracebolt/releases/download/v0.1.0-windows-preview.2/windows-prerelease-install.md).
- [Windows v0.1.0-windows-preview.1](https://github.com/storminator89/Tracebolt/releases/tag/v0.1.0-windows-preview.1):
  unsigned x64 five-scope read-only preview, with a limited hosted Server 2025
  acceptance result. [Historical installation and exact artifact evidence](docs/windows-prerelease-historical/windows-prerelease-install.md).
- [macOS v0.1.0-macos-preview.1](https://github.com/storminator89/Tracebolt/releases/tag/v0.1.0-macos-preview.1):
  unsigned Apple Silicon and Intel service-test archives and matching preparation
  helpers. [Release guide](docs/macos-prerelease.md) and
  [source/native limits](docs/macos-status.md). Publication does not establish
  native enrollment, launchd installation, reboot persistence or notarization.

Manager deployment is separate from endpoint releases. The existing tags and
published assets are unchanged.

## History

The full [development/test log](docs/archive/development-log.md),
[archived planning snapshots](docs/archive/README.md), Git history and
[release records](https://github.com/storminator89/Tracebolt/releases) preserve
prior milestones. They are reference material, not current setup instructions.
