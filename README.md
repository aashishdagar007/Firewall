# Firewall

Cross platform C++17 firewall engine with a React/Vite management UI, packet inspection, rule evaluation, process monitoring, and an HTTP API.

## Project layout

```text
Firewall/
├── backend/
│   ├── config/       Firewall rules and cloud control plane defaults
│   ├── include/      C++ headers and bundled HTTP library
│   ├── scripts/      Backend automation scripts
│   ├── src/          Firewall engine, API, capture, and runtime code
│   ├── tests/        C++ and Python test sources
│   └── Modelfile     Local model configuration
├── frontend/
│   ├── dashboard/    Static dashboard served by the firewall API
│   ├── ui/           React/Vite UI source and package configuration
│   └── website/      Project website source
├── docs/             Architecture, maintenance, and release notes
├── scripts_installer.iss
├── CMakeLists.txt
├── LICENSE
└── README.md
```

Generated build trees (`build/`, `cmake-build-*`), distribution packages (`dist/`), IDE state, logs, and the locally supplied WinDivert dependency remain at the repository root. These are generated or platform-specific assets and are excluded from the maintained source layout.

## Components

- **Packet engine:** C++17 capture, firewall rule engine, deep packet inspection, port scan detection, process monitoring, and event logging.
- **API and dashboard:** The embedded HTTP API serves `frontend/dashboard/`. The independent React/Vite UI lives in `frontend/ui/` and writes its production build to that dashboard directory.
- **Cloud and security modules:** Optional cloud control configuration, hash-chain ledger, BVUDP receiver, rate limiting, IPC, and update support.
- **Platform support:** Enforcement-only capture. Windows requires the bundled WinDivert backend and elevation; Linux requires NFQUEUE support and root privileges. Startup stops with an error if the enforcement backend cannot attach.

## Build the backend

Requirements: CMake 3.20+, a C++17 compiler, and platform build tools. Threads are required. Windows uses the bundled x64 WinDivert dependency. Linux requires `libnetfilter_queue` (`libnetfilter-queue-dev` on Debian/Ubuntu). OpenSSL is optional.

```powershell
cmake -S . -B cmake-build-debug
cmake --build cmake-build-debug --config Debug
```

On Linux, run with root privileges and configure the system's firewall rules to queue the traffic that should be inspected. On Windows, run elevated; CMake uses the bundled WinDivert files by default. You may set `-DWINDIVERT_DIR=<WinDivert directory>` to select another complete x64 distribution. The current Windows backend enforces IPv4 and blocks IPv6 until IPv6 rule parsing is implemented.

The CMake build copies configuration and the static dashboard alongside the executable. Run the executable from the build directory, or pass paths explicitly:

```text
firewall [rules-file] [log-file] [dashboard-directory] [api-port]
```

When launched from the CMake build directory, defaults are `config/rules.conf`, `logs/aegix.log`, `dashboard/`, and port `8080`. CMake copies the config and dashboard assets into that directory.

## Build the frontend

```powershell
cd frontend/ui
npm install
npm run dev
```

Create the static dashboard served by the C++ API with `npm run build`. The output is `frontend/dashboard/`.

## Tests

The CMake project defines the backend tests. Build with CMake and run `ctest --test-dir cmake-build-debug --output-on-failure` (use the matching configuration/build directory on your platform).

## Configuration and API

- `backend/config/rules.conf` contains the default firewall rules.
- `backend/config/cloud_config.json` contains local control plane defaults; set `AEGIS_CONTROL_URL` to configure a remote endpoint.
- The API listens on port 8080 by default and exposes live statistics, packet history, rule management, process information, anomalies, connections, ledger entries, and scan alerts. See the API route definitions in `backend/src/api_server.cpp`.

## Documentation and license

Additional architecture and maintenance notes are in `docs/`. This project is distributed under the MIT License; see `LICENSE`.
