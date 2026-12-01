# Application availability observations (source candidate)

This opt-in LAN-manager feature makes HTTP or HTTPS observations **from the
management server**. It does not inspect endpoint health or establish that an
application works correctly. HTTP 2xx means only that the selected resource
returned that status. Failures can reflect the manager's DNS, network, firewall
or trust store rather than an application failure.

Without `--application-checks-config`, browser-managed settings apply and start
disabled. Administrators can save an inert draft, then explicitly review and enable
it in **Settings → Application check setup**. See the
[persisted setup contract](application-checks-configuration-design.md). An explicit
startup file overrides browser settings as read-only, including when disabled.
Loading configuration, constructing the monitor and polling status perform no DNS
lookup or check. This source change supplies no real targets and changes no host,
network, certificate, permission or service configuration.

An optional [v2 DNS/TCP extension](application-network-checks.md) adds bounded
manager-side resolution and connect-only observations. V1 HTTP configuration and
wire status remain unchanged; v2 keeps each protocol's result fields distinct.

On **Overview → Application checks**, fresh check errors and now-expired leaf
certificates from fresh observations appear first, followed by expiring certificates, unknown results,
and other successful checks. Ties keep their incoming order. In a multi-target
view, each flagged or unknown target is counted once, at its highest priority:
**Review now** (error or expired), **Review soon** (expiring), or **Unknown**. A stale result is unknown, not a current failure or
certificate alert. This dashboard summary does not schedule probes or open incidents.

## Explicit target authority

A local operator may separately provision a private, manager-owned configuration
file and pass its absolute path with `--application-checks-config PATH`. Existing
LAN protected-file rules apply: regular file, one hard link, no symlinks, no
other-user access, and protected path ancestors. Invalid supplied configuration
fails startup closed. Non-Linux protected-file loading is unsupported.

A minimal disabled file is:

```json
{"schemaVersion":"tracebolt.application-checks-config.v1","enabled":false}
```

Enabled files require all these fields:

- `schemaVersion`: `tracebolt.application-checks-config.v1`
- `enabled`: `true`
- `managerInstanceId`: exact enrolled manager ID, or `""` in manual mode
- `operatorOrigin` and `profile`: exact current LAN-manager origin and profile
- `checksFromManagerAcknowledged`: `true`
- `intervalSeconds`: integer between 60 and 3600
- `targets`: one to eight objects, each containing:
  - `id`: distinct, nonsecret 1–48-character lowercase identifier using letters,
    digits, underscores or hyphens. This identifier is shown to operators.
  - `url`: one fixed HTTP/HTTPS resource, at most 1024 ASCII characters
  - `allowedAddresses`: one to sixteen distinct canonical numeric IP addresses
  - `allowPrivateLAN`: explicit boolean; `true` admits RFC1918 or ULA destinations
  - `plaintextHTTPAcknowledged`: `true` for HTTP; `false` for HTTPS

Choose a **side-effect-free, credential-free health resource**. Every check sends
GET. Do not select an action URL or include secrets in the path or ID. User
information, queries, fragments, percent escapes, custom headers, arbitrary
methods, credentials and request bodies are unsupported. Noncanonical paths and
ports are rejected. Unknown, duplicate, case-aliased and null fields fail closed.

The plaintext acknowledgement concerns requests to that application. It is
separate from Tracebolt's operator/agent transport profile: an HTTPS manager may
intentionally check HTTP, and an HTTP-test manager still verifies HTTPS target
certificates normally. HTTP rows visibly identify `targetScheme: "http"` and
`tls.state: "not_applicable"`.

Explicit file configuration is an immutable startup snapshot. Changing, removing
or disabling that file takes effect on the next separately authorized manager
restart. Browser-managed settings instead support save-disabled, reviewed enable
and stop-and-join disable without a restart. Neither path has a one-shot trigger.
Restart discards old results. Stop the manager to stop checks immediately. Configuration binds origin/profile
and, where present, the existing enrolled manager ID; no identity is created.

## Destination and transport policy

Every hostname is resolved for every check using the manager's existing system
DNS/search rules, including single-label LAN names. The original configured name
remains the HTTP Host and TLS verification name. **All** answers must pass address
policy and belong to that target's exact numeric allowlist. No answers or more
than sixteen answers fail closed. DNS changes outside the allowlist produce an
unknown/destination-blocked result without a connection. Numeric URLs must belong
to the allowlist. One deterministically selected numeric address is pinned for
TCP; the original hostname remains HTTP Host and TLS verification name. There is
no second resolution or fallback connection.

Private-LAN permission never admits loopback, link-local, multicast, unspecified,
translation or other conservatively excluded special-purpose ranges, nor the
explicit AWS/GCP/Azure metadata addresses. IPv4-mapped DNS answers use IPv4 rules.
Configured mapped addresses and scoped IPv6 addresses are rejected. This is a
conservative safety policy, not general service discovery.

HTTPS uses normal hostname and chain verification with existing system trust
roots, TLS 1.2 or later, and HTTP/1.1. Private-CA services cannot pass unless their
trust already exists on the manager. This feature never installs a CA and has no
insecure-verification or custom-CA option. No proxy environment, redirect
following, cookie jar, compression, connection reuse or retry is used. Redirect
status is a failed HTTP observation; its destination is never followed.

Each attempt has a five-second deadline covering DNS, connection, TLS, response
headers and bounded body discard. Response headers are capped at 16 KiB; at most
4 KiB of body content is read and discarded. Content, error text, URLs, resolved
addresses and certificate subjects are never stored, logged or returned. Only
HTTP status and verified leaf expiry are interpreted. A body error does not undo
a received status: this is a status/header observation, not a content test.

Checks run sequentially, at most one connection per target per sweep. The next
sweep waits the configured interval after the preceding sweep finishes. There
are no catch-up bursts or overlapping runs. Cancellation joins the worker before
manager stores close. No SQLite transaction or store connection participates.

## Read-only status

`GET /api/application-checks/status` is available only through the authenticated
LAN operator surface, with existing origin, authority, session and named-read
boundaries. It is absent from the development manager and agent ingress. The
LAN Overview presents a compact read-only panel with the application ID, explicit
HTTP/HTTPS transport, HTTP result, separate leaf-certificate expiry and original
observation age. Reload fetches retained status; it never triggers a check.
Polling pauses when hidden, aborts on unmount/access changes and cannot overlap.
Read errors and locally stale evidence cannot remain successful. Disabled mode
shows the supported HTTP/HTTPS, DNS and TCP kinds and a collapsed setup guide
pointing to Settings.
It says checks are not running; it does not infer whether a disabled file exists.
Enabled mode shows the configured completion-based interval, freshness limit
and reason-specific help inside the scope disclosure. The fixed source-guide
link opens separately without a referrer and contains no target information.
Overview remains read-only; the separate administrator-only Settings form owns
configuration changes and explicit enablement.

The response has schema `tracebolt.application-checks.v1`, `vantage:
"management_server"`, server time, enabled/cadence/freshness fields, and at most
eight latest rows. Polling never performs a check.

Each row identifies its nonsecret ID, target scheme and original observation
start time. States are:

- `ok`: received HTTP 2xx
- `http_error`: received non-2xx; 3xx has reason `redirect_blocked`
- `network_error`: DNS, connection, timeout or HTTP protocol/read failure
- `tls_error`: TLS handshake or certificate verification failed
- `unknown`: not checked, cancelled, blocked destination or stale observation

TLS is separate: `valid`, `expiring` (within 30 days), `expired`, `unknown` or
`not_applicable`. `expiresAt` is the **verified leaf certificate** expiry only,
not the full chain's future lifetime. Certificates that are expired, untrusted or wrong-host at handshake
cannot yield trusted expiry. HTTP may succeed while a certificate is expiring;
HTTP failure can accompany a currently valid certificate. For a still-fresh
observation, the known leaf expiry is reclassified against current server time
without a new check. An earlier HTTP success can therefore coexist with an
expired leaf. These labels describe the certificate verified at the last
observation, not a new handshake or continued chain validity.

Freshness allows the configured interval plus the complete bounded sequential
round and one in-progress check. Older or future-dated observations become
unknown; current HTTP status and verified TLS expiry are cleared, preserving the
original timestamp. HTTP TLS stays not-applicable. Cancelled work never replaces
a prior observation with a synthetic failure.

The [persisted setup contract](application-checks-configuration-design.md)
describes the source candidate’s administrator flow, capability, protected state,
revision/generation lifecycle and audit boundaries.

## Scope and remaining gates

Raw check results exist only in memory. The [recent observation history](application-check-history.md)
retains up to 32 completed outcomes per target for at most 24 hours; it is a
sampled snapshot, not uptime or a durable incident archive. The separate opt-in [local incident workflow](application-local-incidents.md) can
persist fixed completed-outcome evidence with confirmed recovery and mark-seen
controls. It does not change raw status/history retention. There is no external
alert delivery, endpoint association, DB/backup check, content matching,
credential support or automatic target discovery. Existing device pages, health incidents and
external alarm behavior are unchanged.

Tests use invented configuration, injected transports and local/in-memory TLS
fixtures. They do not establish real application reachability, production trust,
installed-service acceptance or deployment. Native target selection, authorized
provisioning, publication/CI and hosted browser acceptance remain separate work.
Local browser rendering could not be verified in the editing environment; no
local screenshot or responsive-browser acceptance is claimed.
