# Advancements from `version-2` to current `main`

**Comparison basis:** `version-2` at `a05f452` against `main` at `b540df0`.
**Prepared:** 2026-11-07. Generated build trees and binaries are excluded from
the feature summary. The branch diff includes extensive generated artifacts;
those are not treated as product advancements.

This is a source/history inventory, not a claim that every feature is complete
or production-ready. Where documentation reports evidence or open gaps, those
limits are retained below.

## Product and architecture

- Refactored the C++ project into `core/`, `gui/`, `include/`, `src/`, and
  related component directories, with a unified Windows executable that can
  run as an SCM service and launch a desktop UI through IPC.
- Added Windows service install, start, stop, upgrade-path, and uninstall
  handling, plus a launch coordinator that waits for service readiness before
  opening the UI.
- Added a Windows Inno Setup installer, runtime dependency staging, resource
  metadata, signing helper scripts, and a documented installer build flow.
- Added a React/Vite marketing website with download consent, cookie consent,
  legal center, installation guide, architecture and feature sections.

## Firewall and network enforcement

- Added mandatory Linux NFQUEUE enforcement and a managed nftables guard;
  startup checks for enforcement readiness and supported packet paths.
- Added explicit fail-closed handling for unsupported/fragmented traffic and
  IPv6 guard behavior in the Linux host rules.
- Added Windows WinDivert 2.2.2-A packet interception and installer bundling;
  current docs state IPv4 uses the rule engine and IPv6 is blocked because
  IPv6 rule matching is not implemented.
- Added DNS firewall, traffic shaping, application trust, process monitoring,
  correlation, hardware/MAC monitoring, VPN/NAT foundations, and related
  engine modules.
- Expanded rules/configuration support, including strict parsing and local and
  cloud-managed policy handling.

## Security, API, and persistence

- Hardened API authentication with OS CSPRNG token generation, constant-time
  credential comparison, repeated-failure lockout, loopback binding, and
  removal of unauthenticated token retrieval.
- Added HTTPS-only remote policy synchronization, certificate verification,
  bounded response handling, and strict schema validation.
- Added an integrity-checked hash-chain ledger with restart recovery and
  corruption/torn-write detection; added local graph persistence and richer
  event correlation.
- Added Windows ACL protections for service install data and local runtime
  policy/log paths, plus IPC client checks and secure service lifecycle
  diagnostics.
- Added Linux systemd service packaging and hardening settings.

## Testing and release evidence

- Added CI workflows, unit/integration tests, parser fuzz targets, benchmarks,
  and Windows/Linux build coverage.
- Current release-contract documentation reports successful Ubuntu 24.04
  build/tests and a privileged loopback IPv4 NFQUEUE allow/block test for
  commit `a5ddd8d` (2026-09-29). Evidence is limited to the recorded paths.
- The docs still list open qualification needs, including external/forwarded
  traffic, queue/listener failure, restart/reboot/recovery, performance,
  broader Windows packet integration, and production packaging/signing.
- In the present worktree, the Windows installer compiled after local build
  adjustments, but Windows denied execution of the staged EXE during the IPC
  smoke check. The installer was also built with that smoke check skipped;
  installation, service startup, packet filtering, and uninstall are therefore
  not confirmed by this session.

## Documentation added since `version-2`

- Enterprise release contract and launch roadmap.
- Windows installer build notes and test plan.
- Risk register, project charter/RACI, and device security/UX launch plan.
- RF hardening notes and model documentation.

## Maintenance notes

- `main` includes source migrations, product/web changes, security work, tests,
  and build scripts; it is not a small patch over `version-2`.
- Several advanced feature names describe foundations or prototypes. Use the
  release contract and roadmap as qualification sources before making user,
  security, or sales claims.
- The project has a separate focused maintenance log at
  `docs/maintenance/windows-installer-change-record.md` for the recent
  installer iteration and its verification status.
