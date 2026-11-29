# Read-only patch evidence overview

Open a device and select **Inventory → Updates** to review existing Linux or
Windows observations as an authenticated LAN operator. Capture details appear
alongside the lists they describe.
It is a source feature, not a current patch-compliance/security assessment or
native/release acceptance. Synthetic, unknown-platform and macOS devices do not
gain Linux or Windows patch scope.

## Linux

The default view reads metadata and bounded pages for the separately consented
[complete cached APT candidate generation](complete-cached-updates-extension.md).
It reads the manager's stored capture. If complete-generation data is absent,
its counts remain unknown. Select the bounded preview explicitly to inspect its
separate source.

An eligible generation shows its original capture, known candidates, held
candidates, unknown comparisons, compared/installed counts, and original oldest
index modification time and age at capture. Capture age and package-index age
remain distinct. Index timestamps cannot prove a successful repository refresh;
metadata younger than 48 hours still has unknown source freshness. Completion
means all declared known rows arrived, not that every package was comparable or
that the device is fully patched. Candidate installation, dependencies, phased
rollout, CVEs and reboot needs remain unchecked.

Newer failed capture attempts and transfer states keep their own original times.
They never replace or refresh an earlier complete capture. A pending transfer
becomes expired at its original deadline even without a metadata refresh. The
original 24-hour generation limit still hides candidate counts. Refresh reads
the manager only, and does not reset capture or cache age.

## Windows

Updates reuses the admitted Windows inventory resource and shows both sources
on the same page:

- [Offline cached WUA results](windows-update-inspection.md): original capture,
  quality, observed-count exactness/lower bound, retained row count, unknown cache
  freshness, method and scope limits. Installed, hidden and driver updates are
  excluded; zero results is not proof of patch coverage.
- [Patch context](windows-patch-context.md): original capture, reported
  build/revision, retained-event count, method/partial-read coverage and checked
  reboot indicators. A successful empty history does not claim a QueryHistory
  read. Partial results without retained rows do not claim a successful row read.
  Retained installation/removal events are not current installed-update inventory.
  Unknown indicators never become reboot clearance or an urgent reboot verdict.

Totals are not combined. A denied or unavailable latest source is not replaced
with an older successful retained source in the overview. Earlier captures remain
available only through their existing, explicitly labelled source-view disclosure.
Future, expired, invalid, revoked or session-ended projections retain their
existing hiding rules and cannot become successful zero-count observations.

## Source navigation and boundaries

Opening an update view reads previously captured observations. Separate
review controls govern package and update jobs, with their own local grants
and explicit review steps.

No API, wire, ledger, consent, collection, authority, CI/workflow, host or security
configuration changes are introduced. The existing English/German controls and
keyboard-accessible device tabs are reused. Verification uses invented source
and DOM fixtures, including original-age expiry, unknown/partial counts,
late-response cancellation and deliberate source navigation.
