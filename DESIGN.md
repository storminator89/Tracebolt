# Tracebolt dashboard

Tracebolt is a workbench for administrators deciding which device or event needs a closer look. The reporting device ledger is the primary surface.

## Shared system

- Modern-minimal application screens, using the existing Tracebolt palette and locally bundled Inter.
- In dark mode, ground `#101a21`, work surface `#17242c`, controls `#1b2a32`, text `#e2e9eb` and selection `#77d5bf`. The light theme uses `#f6f8f9`, `#ffffff`, `#fafcfc`, `#26363b` and `#087f72`.
- Use theme roles from `web/src/styles.css` and shared spacing and type from `web/src/tokens.css`. Reserve accent for selection, focus and primary actions. Keep figures tabular.
- The main bar carries destinations and session controls. On small screens the drawer carries the same navigation. Device tabs stay close to identity and contact.
- Use a row for comparable records, a divider for a new topic and an inset surface for an active tool. Give data and the next action the first visible space.

## Screen jobs

| Screen | First question |
| --- | --- |
| Overview | Which records need attention, and which devices are reporting? |
| Devices | Which device should I open or set up? |
| Investigations | What happened, and which check can I do next? |
| Device overview | What is the last observation of this machine? |
| Inventory | Which records belong to the current source? |
| Patch evidence | Which update sources were read and when? |
| Logs | What happened, and can I read the selected entry? |
| Health | What is observed, and which checks are configured? |
| Details and evidence | What supports this observation? |
| Capabilities | Which data and tools does this device have? |
| Settings | Where do I configure this part of the manager? |

## State and controls

Keep stale, missing, denied and partial observation distinct. Show the source and its original time beside the result they qualify. Use disclosures for provenance and bounds. Keep consequential confirmations visible at the action. Local evidence, reported telemetry, manager policies and case status each have their own meaning.

Keep keyboard focus visible and leave navigation operable at 390 px. Use text labels with generated pictograms. Each pictogram is a standalone transparent asset. State changes may animate briefly and must respect reduced motion.
