# TUM-OpenSIEM Multi-Platform Operational Guide

**TUM-OpenSIEM** is a sovereign Security Information & Event Management (SIEM) platform engineered for cross-platform deployment across Linux containers, Windows, macOS, and responsive web/mobile browsers.

---

## 1. Windows Desktop Client (Electron Shell)
- **Packaged Output Path:** `dist/desktop/win-unpacked/TUM-OpenSIEM.exe`
- **Architecture:** Native Windows desktop wrapper built via Electron Shell (`Tum.Siem.Web/electron/main.cjs`).
- **Capabilities:**
  - Desktop notification integration for critical security alerts.
  - Windows System Tray resident mode for direct access to the web console.
- **Development Launch Command:**
  ```bash
  npm --prefix Tum.Siem.Web run desktop:dev
  ```

---

## 2. Windows Self-Contained Deployment (`win-x64`) — `PARTIAL`
- **Endpoint Agent: native Windows Event Log.** `Tum.Siem.Agent` reads `Security`, `System`, `Application` and Sysmon channels directly (no NXLog or other forwarder needed) and, with `TUM_CURSOR_STATE_DIR` set, resumes from a saved EventRecordID after a restart (unset, it starts at the newest event). See [Log Ingestion](docs/features/LOG_INGESTION.md#1-ingestion-paths) for settings.
- **Recommended Deployment:** Run the Docker Compose Appliance (`docker compose up -d` on port `5200`, after exporting a strong `CLICKHOUSE_PASSWORD` per [README Quick Start](README.md#quick-start)) or run via .NET 8 SDK (`dotnet run --project Tum.Siem.Server --launch-profile Tum.Siem.Server`).
- **Self-Contained Binary Build (without `PublishAot`):** `Tum.Siem.Server` compiles with `.NET 8.0`; `DuckDB.NET.Data.Full` and `Npgsql` do not currently support server-wide `PublishAot=true`:
  ```powershell
  dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
  ```

---

## 3. Linux Deployment (Ubuntu / Debian / RHEL) — `IMPLEMENTED`
- **Endpoint Agent: native systemd-journald.** On distributions that no longer write `/var/log/syslog` (Ubuntu 22/24, Debian 12, RHEL 9), `Tum.Siem.Agent` reads the journal through `journalctl`, filtered by unit (`TUM_JOURNALD_UNITS`) and priority (`TUM_JOURNALD_PRIORITY`, e.g. `warning` or `err..warning`), and, with `TUM_CURSOR_STATE_DIR` set, resumes from a saved cursor after a restart (unset, it starts at the newest entry). See [Log Ingestion](docs/features/LOG_INGESTION.md#1-ingestion-paths) for settings.
- **Production Container Image:** Built from `Dockerfile` (`mcr.microsoft.com/dotnet/aspnet:8.0-bookworm-slim` multi-stage build running as non-root user `tumsiem`), listening on HTTP `:5200` and Syslog UDP/TCP `:5514`.
- **Self-Contained Linux Runtime:**
  ```bash
  ./Tum.Siem.Server --urls "http://0.0.0.0:5200"
  ```
- **Benchmark Verification Standard (`EI-VS Rule 5`):** Any micro-benchmark references in [`tests/Tum.Log.Tests/TumSiemThroughputBenchmarkTests.cs`](tests/Tum.Log.Tests/TumSiemThroughputBenchmarkTests.cs) reflect isolated in-memory channel burst tests (`no disk flush`). Sustained disk-flushed soak benchmarks in [`tests/Tum.Log.Tests/TumStressTest24hSoakBenchmark.cs`](tests/Tum.Log.Tests/TumStressTest24hSoakBenchmark.cs) remain uncertified until multi-hour live storage telemetry is recorded.

---

## 4. macOS Runtime (Apple Silicon & Intel) — `PARTIAL`
- **Apple Silicon (`osx-arm64`) Artifact:** `dist/osx-arm64/Tum.Siem.Server` (`dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r osx-arm64 -o dist/osx-arm64`)
- **Intel (`osx-x64`) Artifact:** `dist/osx-x64/Tum.Siem.Server` (`dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r osx-x64 -o dist/osx-x64`)
- **Execution (from the matching publish directory, e.g., `dist/osx-arm64` or `dist/osx-x64`):**
  ```bash
  cd dist/osx-arm64   # or: cd dist/osx-x64
  chmod +x Tum.Siem.Server
  ./Tum.Siem.Server --urls "http://0.0.0.0:5200"
  ```

---

## 5. Tablet & Mobile Progressive Web App (PWA)
- **Architecture:** Responsive **Progressive Web App** delivered by `Tum.Siem.Web`.
- **Mobile Capabilities:**
  1. **Add to Home Screen:** Standalone full-screen viewport on iOS Safari and Android Chrome.
  2. **Mobile Navigation Drawer & Thumb Bar:** Single-hand navigation controls and collapsible sidebar drawer with >=44px touch targets.
  3. **Service Worker Caching:** Static asset caching (`sw.js`) for resilient mobile connectivity.

---

## 6. Multi-Target Build Script
```powershell
.\build-all-platforms.ps1
```
