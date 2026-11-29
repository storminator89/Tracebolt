# Focused source checks and complete release validation

Routine pull requests and pushes to `main` use **Focused source checks**. They
always build and vet all Linux Go source, cross-build all Windows/amd64 source,
and type-check/build the entire UI. Pull requests do not run the browser or
UI interaction suites. Pushes to `main` retain these checks, as do the full
validation and release paths that already depend on them. Compilation is not
native acceptance.

The macOS source workflow still cross-compiles both Darwin architectures for
affected pull requests. Its separate synthetic UI job runs only on pushes to
`main`; the focused PR workflow already checks the production frontend build.

The source selector compares the exact checked-out commit (including a PR merge
commit) with the PR base or push-before SHA. It reads Linux and Windows Go package
metadata, merges runtime, internal-test and external-test import edges, and follows
reverse dependencies transitively. Test files and Go embed inputs select their
owning packages. Only Linux-runnable packages execute here; Windows-only source
still receives the whole Windows build and its Linux-runnable dependents are
selected. No test result or package is inferred from a timing weight.

Missing history, deleted/renamed/unrecognized files, dependencies, workflow or
security-contract changes broaden to all Linux non-race source packages. Shared
UI and unmapped UI-affecting changes broaden to all existing browser entry points
and UI interactions. This fallback does **not** invoke the race workflow.
The exact generated `tests/security/go_failure_allowlist.json` is the sole
security-directory exception: only an ordinary modification with unchanged Git
mode 100644, a regular no-follow checkout file, and byte-for-byte equality to a
fresh canonical derivation of every current Go source byte and test root qualifies.
Invalid, missing, deleted, type/mode-changed or forged data keeps broad selection;
the existing runtime allowlist guard still applies. Actual Go edits still select
their dependency closure, and reporter/generator/selector or shared-file changes
still broaden normally.

The focused workflow also verifies the failure reporter's exact source
vocabulary before selecting affected code. When Go sources change, refresh
the checked-in manifest in the same change with the canonical
`derive_allowlist(ROOT)` recipe in the [native runner notes](../tests/windows_native_acceptance/README.md).
Do not relax the byte comparison to make a stale manifest pass.

Ordinary recognized API/UI changes select their dependent packages and existing
browser flows. Vite's actual dependency graph selects related UI tests. New
unknown features broaden until an explicit reviewed flow mapping exists.

The eight exact MSI fixture/runner/scene-input paths in `pr_checks.py`'s `DOMAIN_SCRIPTS`
select the existing full `windows-fleet-msi` flow. Its entry point keeps all
fleet, saved-worklist, reusable, scheduled and recent-package captures, and the
selector still invokes the multi-package catalogue companion and validates its
report. The common MSI compiler/router is covered by that complete flow. This is
an exact dependency-ownership map, never a `web/scripts/` or filename-prefix
exemption. Inert contracts check the current direct source consumers and all
capture calls. A new consumer outside this owned set requires review of its
flow coverage; unknown capture/runner names and general helpers stay broad.
The catalogue scene manifest is shared with the report validator; its exact
required scenes and viewport coverage remain checked by the inert contracts.
Three exact existing MSI UI inputs whose names predate the domain aliases
(`windows-fleet-managed-msi.css`, `windows-fleet-managed-msi.test.tsx` and
`windows-reusable-managed-msi.test.tsx` under `web/src/`) select that same complete
flow. They remain normal changed/related Vitest inputs; no similarly named
unknown file inherits this exception.

### Ordinary-change selection examples

These expectations describe selection, not measured speed or executed tests:

- Canonical generated allowlist metadata alone selects no affected packages or
  domain flows, only after the unchanged exact-byte/mode guard succeeds. With
  actual Go changes, their owner and reverse-dependency selection is retained.
- An exact owned MSI script selects no affected Go package by itself, and selects
  the complete fleet MSI flow plus its catalogue companion. With Go/UI changes,
  selections are unioned; a shared/security/unknown path still broadens the run.
- Recognized domain Go tests and graph-declared embed fixtures select their
  owning package and reverse dependents, including test-import dependents.
  A nested embed with an unmapped basename/parent still broadens web when its
  reverse dependents reach the API/manager; Go ownership alone is not UI coverage.
  Recognized `web/src/` domain tests/fixtures retain changed and related UI test
  selection and their existing browser entry point.
- Unowned JSON/testdata, `tests/fixtures/`, and `tests/e2e-review/` files still
  broaden both Go and web selection, even when their names appear domain-specific.
  Runtime file reads and cross-domain fixture/helper ownership are not inferred
  from a basename. They need separate dependency evidence before narrowing.
- Markdown docs alone select no affected packages or domain flows. Other unknown
  documentation formats, deletions, renames and type changes stay broad.
- Shared UI source such as `web/src/api.ts` broadens web selection. Shared Go,
  security, selector, reporter/generator, workflows, dependency manifests and
  unknown script helpers retain their existing broad fallback. This selector
  change itself therefore runs broad checks when introduced.

Every case still retains the whole-source builds, fixed authorization/durability
roots. The UI authorization checks and authenticated browser smoke described
above run in the focused workflow only on a push to `main`.
An empty affected selection never means an empty CI gate. Static representative
graphs establish these selection contracts; actual package counts require the
exact hosted Linux/Windows package graph.

Ten exact existing regression roots always run: named authorization/revocation,
certificate/activation admission, durable telemetry replay, claim rollback,
missing Windows event authority, Linux/Windows mutation fences, journal durability,
and Windows used-state loss. A missing, duplicate or skipped critical root fails.
Selected Go packages otherwise run their ordinary non-race tests, excluding only
the two existing dedicated dense/guided roots retained in full validation.

Six existing login/bootstrap/password/logout/expiry/interrupted-logout browser
cases run on a push to `main` via the explicit `--pr-smoke` selection. Their exact positive
completion is required, and they use distinct PR-only result names. The default
LAN browser invocation still runs every existing case. Domain-specific entry
points use their existing fixture setup, exact screenshot checks and completion
reports; existing standalone browser evidence validators are reused. Reduced
checks cannot supply a complete browser or native-acceptance claim.

Raw Go JSONL/stderr and UI runtime output remain private temporary files. Failed
Go checks use the existing source-allowlisted finite diagnostic projection; UI
and browser output identifies the fixed stage/flow. Successful selected public-safe
screenshots and existing normalized reports are retained for three days in
`focused-ui-review-<sha>`. No raw traces, manager logs, credentials or real telemetry
are uploaded, and these artifacts are never release proof.

## Full and release gates

The **Validate** workflow keeps its path, job names, all race packages and roots,
dense matrix, native/runtime checks, full UI/browser suite, artifact retry,
source/run/attempt bindings and exact aggregate evidence. It runs on a push to `main`, on manual dispatch, and nightly at 02:17 UTC,
not on pull requests. The fixed public Debian
feed compatibility check also runs in these full invocations. Native installation
and Setup acceptance workflows remain separately owner-dispatched with their
existing approvals; this change never calls or schedules them.

All three release workflows require `full_validation_run_id`. Before candidate
build/verification and again before publication, a read-only preflight requires:

- the explicitly named full Validate run, never a search for the latest run;
- the exact released source SHA on `main` in this repository;
- a completed successful run and unchanged current attempt;
- every expected full job exactly once, successful, with the exact source/attempt;
- all exact-race aggregate verification steps completed successfully.

Focused PR checks, a PR merge SHA, skipped/failed/missing/duplicate jobs, foreign
repositories, stale attempts, and the publisher SHA substituted for the Windows
accepted source SHA all fail this gate. Windows' accepted source tree and exact
manual native-proof verification remain independent and unchanged. The preflight
has read-only Actions access; it cannot dispatch a workflow or publish anything.
Full source evidence is actor-independent: a maintainer or bot may legitimately
trigger read-only tests of the same exact repository/main source. This establishes
source-test completion only. It never substitutes for the unchanged owner/actor,
manual-consent and native/publication authorization checks.

For a release, manually run full Validate on the exact source or wait for its
nightly run, then supply that successful run ID together with the existing release
and native acceptance inputs. A new source commit requires matching new evidence.

## Checks and rollout

The focused aggregate is **PR build and affected-flow checks**. It runs even when
its prerequisites fail. On a pull request it requires successful selection, Go
checks and a frontend build, and requires the browser job to be skipped. On a
push it requires all four jobs to succeed. Missing, unexpected, cancelled or
failed required checks fail the aggregate. The old full aggregate name **Go tests and build-only
platform checks** retains its full meaning and is not reused for reduced coverage.
Any external required-check policy must be reviewed for these distinct names;
this source change does not edit branch protection or repository settings. A
read-only observation on 2026-10-12 found no enforced main branch protection/check
contexts or rulesets; that is not a guarantee about future configuration.

There is no promised runtime target. Shared/unknown changes intentionally cost
more, and affected-package tests can still be substantial. Measure the first
hosted focused run before claiming a speed improvement. Full suites, live browser
runs and native acceptance were not executed as part of this source-only redesign;
local validation is limited to inert selection/report/workflow contracts.
