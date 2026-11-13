# Windows installer maintenance record

## Baseline and scope

- Git baseline inspected: `main` at `b540df0` (2026-11-07).
- User-referenced comparison branch: `version-2`.
- `version-2` predates the current Windows service, IPC, WinDivert, installer,
  dashboard packaging, and security work. This record does not replace those
  branch-wide changes; it tracks the focused installer/runtime adjustments
  made in the current worktree.
- Generated files under `cmake-build-*` are build outputs and are not a source
  of truth for the implementation.

## Change 1 — Personal-use default policy experiment (reverted)

- **Files examined:** `backend/src/app/firewall_runtime.cpp`, `backend/config/rules.conf`,
  `backend/config/cloud_config.json`.
- **Finding:** the runtime initializes a BLOCK default, and the local cloud
  bootstrap configuration also specifies `BLOCK`. Changing only the engine
  constructor or rules comments would not establish a durable policy because
  the control-plane config applies its own default.
- **Disposition:** reverted the experimental ALLOW edits. Do not ship an
  unreviewed firewall-policy weakening as an installer repair. Any personal
  desktop profile should be an explicit, separately reviewed configuration
  with its own acceptance tests.

## Change 2 — Windows installer build and payload repair

- **Files:** `CMakeLists.txt`, `backend/scripts/build_windows_installer.ps1`.
- **Intent:** make the Windows installer build select WinDivert explicitly,
  stage runtime assets, require critical files, handle Visual Studio builds
  serially with file tracking disabled, and package only runtime payload files.
- **Observed:** MSVC Release compilation succeeded with WinDivert 2.2.2-A;
  Inno Setup 7 compiled `dist/windows/AEGIS_XII_Setup_v3.exe`.
- **Runtime check:** GUI-to-service IPC smoke launch was denied by Windows
  (`Access is denied`) in this environment. The installer was subsequently
  packaged using the explicit `-SkipIpcSmokeTest` switch. Full install/start,
  packet filtering, and uninstall lifecycle verification remain unconfirmed.

## Change 3 — Maintenance hazard discovered

- **Resolved:** removed the worktree-only forced `CMAKE_INSTALL_PREFIX` override.
  The installer passes its own staging directory through `cmake --install
  --prefix`, so CMake's caller-selected/default prefix remains respected.
- `InstallRequiredSystemLibraries` does not stage the VC runtime for the
  current Visual Studio 2026 generator in this setup. The PowerShell script
  copies `msvcp140.dll` and `vcruntime140.dll` from Visual Studio redist and
  checks for both. This path needs validation on another VS installation and
  with a clean Windows VM.

## Change 5 — Restore tracked firewall default policy

- **Files:** `backend/config/rules.conf`, `backend/config/cloud_config.json`.
- **Change:** reverted the temporary personal-use `ALLOW` experiment to the
  tracked `main` policy (`BLOCK`). The experiment altered enforcement policy
  without packet-policy acceptance tests and was not an appropriate installer
  fix.
- **Verification:** values and policy comments match `HEAD` baseline. No
  firewall service was installed or started as part of this source-only step.

## Change 4 — Signing behavior

- The current script does not sign the output with the repository's
  self-issued development certificate. This avoids presenting a development
  certificate as a trusted production signature. The installer remains
  unsigned; this is acceptable for a local personal-use build, subject to
  Windows policy and user trust prompts.

## Reproduction and future maintenance

Run from an elevated PowerShell only when testing service installation:

```powershell
./backend/scripts/build_windows_installer.ps1 -BuildDir cmake-build-release-hardened -Configuration Release
./backend/scripts/build_windows_installer.ps1 -BuildDir cmake-build-release-hardened -Configuration Release -RunInstallSmokeTest
```

Use `-SkipIpcSmokeTest` only when execution is blocked by the local host; record
the reason and do not count that build as runtime-verified. Before publishing,
record the source commit, toolchain versions, dependency versions, SHA-256 of
the installer, signature state, and results for install, service readiness,
IPv4 allow/block, IPv6 behavior, GUI IPC, upgrade, and uninstall.
