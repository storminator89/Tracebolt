# Windows service upgrade evidence

The Go Windows service has no verified same-identity binary upgrade or upgrade
recovery command. Do not manually replace the executable: the existing Start
operation still requires its exact service configuration and executable to
match the protected receipt. The Rust Basic installer is unrelated.

`windowsservice.ClassifyUpgradeEvidence` is a portable, read-only comparison,
not an operator command. Its inputs are a prior independently held complete
active ownership receipt, the digest of the independently selected candidate,
and observations of three separate objects:

- The executable at the fixed installed path.
- The full SCM configuration of the fixed stopped service.
- The actual complete active ownership receipt read from protected storage.

Each object must match exactly the prior side or the candidate side. All eight
combinations have distinct classifications, including the six mixed cases.
These classifications describe the observed inputs, not an ordered history or
the next operation. If any object is absent, unreadable, inconsistent, or
matches neither side, the result must be unknown. Both sides preserve the same
layout, installation identifier and service SID. A running service, a pending
transition or a different startup configuration is outside this classifier.

A future coordinator would call this comparison once as part of read-only
inspection while holding the protected installer lease and using pinned
file reads and a read-only SCM handle. This classifier is not consulted by
ordinary lifecycle operations and does not change their checks.
It performs no I/O, validates no signature or publisher, gathers no state,
recovers no receipt and does not prove that the values were observed together.
Obtaining and retaining trustworthy native observations, checking ACLs,
proving identity/grant/sequence preservation and validating native interruption
and reboot behavior remain separate prerequisites. A known classification does
not authorize a write, start, rollback, reset, upgrade, or release.
