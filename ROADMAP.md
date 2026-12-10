# rbird: roadmap to BIRD 3.4.0 parity

## Target

A drop-in Rust implementation of upstream BIRD **3.4.0**, pinned to tag `v3.4.0` (peeled commit `c3669497e3949b942d86d07e343092cc439b4659`). The versioned manual and pinned source define the reference surface.[1][2] Build the original C binaries for tests only. Do not link to upstream C, shell out to its daemon, or ship it as a runtime dependency.

**1:1 means observable compatibility**, not identical source layout, internal scheduling, or timing down to a millisecond. The same config, launch flags, control commands and network events must produce equivalent results on the same supported platform. Compare config rejection as well as acceptance, CLI reply framing/codes/output and exit status, route selection/attributes/withdrawals, wire behavior, kernel side effects, reconfiguration, and failure recovery. Normalize only nondeterministic data such as wall clock, ephemeral ports and hostnames. Do not normalize away ordering when callers rely on it, terminal reply codes, route attributes, or retained routes. Throughput, CPU and RSS are measured separately against repeatable upstream workloads; record release budgets and allowed regressions before the release candidate. Never intentionally replicate an unsafe upstream failure; document any necessary divergence and do not call it literal parity.

Linux is the first delivery target. Inventory and test the other targets supported by the pinned upstream build separately; Linux parity is not full platform parity. Windows/TCP control and bundled web UI are not substitutes for an upstream feature and do not count toward parity. Keep extensions separate from the BIRD-compatible execution path. Project release numbering stays separate from the upstream target.

## Starting point

- Verified against the real 3.4.0 binary: `show status` over Unix sockets in both client/server directions, plus nonzero exit on an unknown command. The CLI as a whole is not verified. See [`test/bird340_control.py`](test/bird340_control.py).
- Verified with two `rbird` instances: a localhost BGP session carrying IPv4 and IPv6. This is not BGP parity with upstream.
- Parser, filters, RIB and BGP exist, but are partial. The `kernel` protocol is an in-memory sink. Device/Direct do not provide upstream interface behavior. Do not infer feature coverage from accepted keywords or README claims.

## Milestones

| ID | Work | Exit test |
|---|---|---|
| **M0 - Reference and test harness** | Build/cache a C reference from the pinned commit. Inventory exact binaries, flags, grammar productions, CLI commands/reply codes, net types, protocols, build options and platform gates. Track each as `missing`, `partial` or `verified`, with a fixture ID for `verified`. Define a shared fixture format, bounded timeouts and Linux network-namespace runner. Confirm source provenance/license terms and preserve notices before landing any upstream-derived implementation. | CI can run the same fixture against both binaries, flag a deliberate mismatch, and repeat without changing host routes. No verified item without a passing comparison. |
| **M1 - Config, control and reload** | Match invocation, paths, Unix control socket, daemon/client CLI and reply protocol, logging, pidfile, privilege drop and signal behavior. Port lexer/parser, includes, symbols, templates, type checking and filter semantics incrementally. Add configure check/soft/undo/timeout, shutdown and reconfiguration behavior with installed routes and active peers. | Reference config corpus has matching acceptance/rejection and diagnostics where observable. `birdc`/`birdcl` interop passes both ways for the command inventory; unchanged protocols stay up across soft reconfiguration when upstream does. |
| **M2 - Routing core and OS integration** | Port route identity, route sources, channel lifecycles, typed tables, import/export, filtered routes, selection and dependency-driven next-hop resolution. Bring up Device, Direct, Static, Pipe and Kernel; implement real Linux interface/address discovery and route reconciliation, VRFs, ECMP and MPLS primitives where supported. | Identical selected and alternative routes, route notifications, withdrawals and kernel FIB after add/replace/delete, interface and resolver changes, and restart. Check IPv4 and IPv6; include route ownership and ECMP. |
| **M3 - BGP parity** | Implement exact per-family capability negotiation, next-hop and attribute handling, import/export policy and best-path behavior. Cover eBGP, iBGP, route reflectors, route servers, confederations, ADD-PATH, refresh, GR/LLGR, Roles/OTC, dynamic peers, limits and upstream-supported transport options. Cover all negotiated families, including the VPN/EVPN handoff to M4. | Run mixed Rust/C topologies, with each side playing each role. Compare selected and advertised routes and withdrawals after policy change, session reset, refresh and family renegotiation. A session reaching `Established` is not sufficient. |
| **M4 - Remaining protocol surface** | Port BFD, OSPF, RIP, Babel, RAdv, RPKI, BMP, MRT, Aggregator, Bridge, EVPN and L3VPN. The full upstream protocol inventory includes these plus the components covered in M2/M3.[1][2] Use M2 primitives for platform-gated features and M3 for VPN/EVPN signaling. | At least one reference-driven happy path, policy/state transition and recovery scenario per feature cluster; compare protocol state, installed/exported routes and any emitted telemetry or dumps. Platform-gated features must match the reference on that platform, not silently no-op. |
| **M5 - Other platforms and release candidate** | Port remaining pinned upstream platform backends, packaging and service behavior; run multi-protocol topologies, scale/churn/soak tests and release benchmarks. Audit compatibility matrix, documented differences, runtime artifacts and release instructions. | No open in-scope `missing` or `partial` entries for declared targets, no unexplained diffs in the reference suite, mixed-peer interop passes, benchmarks meet agreed budgets, and artifacts work without the C reference. Report parity per platform and list any deliberate deviations before claiming 1:1. |

Stages mark dependency gates, not a mandate to finish every CLI command before touching the RIB. Land end-to-end slices. M1 CLI/parser work can run alongside M2 routing core; new protocols use the tested channel contract instead of each inventing its own route lifecycle.

## First three PRs

1. **Reference harness + matrix.** Keep `test/bird340_control.py` as the first fixture and make it runnable in CI with the pinned reference. Record `show status` as verified only for the assertions the fixture makes. Include base protocol/config/platform inventory and retain raw outputs when a comparison fails.
2. **Config + static route vertical slice.** Run the same dual-stack Static config through C and Rust. Cover valid and invalid configs, `show protocols`, `show route all`, and add/replace/withdraw via reconfigure, with exact route attributes and stable CLI reply codes. Add the failing comparison before each Rust change.
3. **Mixed BGP vertical slice.** Run BIRD 3.4.0 and `rbird` as peers in an isolated network; swap roles. Assert IPv4/IPv6 advertisements and withdrawals, preservation of next hops and communities, and peer/RIB state after reload. Extend to alternate routes and restart only after the baseline passes.

## Sources

[1] https://bird.nic.cz/doc/bird-3.4.0.html — BIRD 3.4.0 User’s Guide
[2] https://gitlab.nic.cz/labs/bird/-/commit/c3669497e3949b942d86d07e343092cc439b4659 — BIRD v3.4.0 release commit
