# Third-Party Notices and Attribution

TUM-OpenSIEM (`TUMOhm/tum-socs`) bundles, links, or references the following third-party software packages. License identifiers below reflect package metadata in project manifests (`*.csproj` and `Tum.Siem.Web/package.json`) and infrastructure deployment definitions.

## 1. Repository License Split

| Component | License | Location |
| :--- | :--- | :--- |
| Core SIEM Platform (`Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `Tum.Siem.Agent`, `Tum.Siem.Web`, `integrations/n8n-nodes-tum-opensiem`) | GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`) | [`LICENSE`](LICENSE) |
| `Tum.Log` Logging SDK (`Tum.Log/`) | Apache License, Version 2.0 (`Apache-2.0`) | [`Tum.Log/LICENSE`](Tum.Log/LICENSE) |

---

## 2. .NET NuGet Dependencies (`Tum.Log`, `Tum.Siem.*`, `tests/Tum.Log.Tests`)

| Package | Declared Version(s) | License | Notes |
| :--- | :--- | :--- | :--- |
| `Microsoft.Extensions.*` (`Configuration`, `Configuration.Abstractions`, `Configuration.Binder`, `DependencyInjection`, `DependencyInjection.Abstractions`, `Hosting.Abstractions`, `Http`, `Logging`, `Logging.Abstractions`, `Options`, `Options.ConfigurationExtensions`) | `5.0.0`, `5.0.2`, `8.0.0`, `8.0.1`, `8.0.2`, `10.0.0` | MIT | Microsoft .NET extensions (`Tum.Log`, `Tum.Siem.Infrastructure`, `tests/Tum.Log.Tests`) |
| `System.IO.Pipelines` | `8.0.0` | MIT | High-performance streaming I/O (`Tum.Siem.Infrastructure`) |
| `System.IdentityModel.Tokens.Jwt` | `8.1.2` | MIT | JWT creation and signature validation (`Tum.Siem.Infrastructure`) |
| `Npgsql` | `8.0.6` | PostgreSQL License | PostgreSQL ADO.NET driver (`Tum.Siem.Infrastructure`) |
| `AWSSDK.EC2` | `4.1.6` | Apache-2.0 | Optional AWS EC2 fleet provisioning client (`Tum.Siem.Infrastructure`) |
| `MaxMind.GeoIP2` | `5.2.0` | Apache-2.0 | Offline GeoIP2 / GeoLite2 `.mmdb` reader (`Tum.Siem.Infrastructure`) |
| `DuckDB.NET.Data.Full` | `1.5.6.1` | MIT | DuckDB .NET bindings (`Tum.Log`) |
| `DuckDB.NET.Bindings.Full` | transitive (via `DuckDB.NET.Data.Full`) | MIT | Transitive runtime dependency; embeds the DuckDB engine (MIT; `Tum.Log`) |
| `Apache.Arrow` | transitive (via `DuckDB.NET.Data.Full`) | Apache-2.0 | Transitive runtime dependency (`Tum.Log`) |
| `Swashbuckle.AspNetCore` | `6.6.2` | MIT | OpenAPI / Swagger UI generation (`Tum.Siem.Server`) |
| `Microsoft.NET.Test.Sdk` | `16.11.0`, `17.12.0` | MIT | Test runner host (test project only) |
| `xunit` | `2.9.2` | Apache-2.0 | Test framework (test project only) |
| `xunit.runner.visualstudio` | `2.8.2` | Apache-2.0 | Visual Studio / `dotnet test` adapter (`net8.0` / `net10.0`, test project only) |
| `xunit.runner.visualstudio` | `2.4.5` | MIT | Legacy `net5.0` test adapter (test project only) |
| `coverlet.collector` | `6.0.2` | MIT | Code coverage collector (test project only) |
| `Newtonsoft.Json` | `13.0.3` | MIT | JSON helpers (test project only) |

---

## 3. Frontend & Desktop Dependencies (`Tum.Siem.Web/package.json`)

| Package | Version Range | License | Usage |
| :--- | :--- | :--- | :--- |
| `react`, `react-dom` | `^19.3.1` | MIT | Web Console UI runtime |
| `lucide-react` | `^1.66.0` | ISC | Icon library |
| `clsx` | `^2.1.1` | MIT | Conditional class composition |
| `tailwind-merge` | `^3.7.0` | MIT | Tailwind class resolution |
| `d3-geo` | `^3.1.2` | ISC | Geographic map projections for Global Threat Map |
| `topojson-client` | `^3.1.0` | ISC | TopoJSON decoding for Global Threat Map |
| `world-atlas` | `^2.0.2` | ISC | World map topology dataset for Global Threat Map (Natural Earth source data is public domain) |
| `tailwindcss`, `@tailwindcss/vite` | `^4.3.3` | MIT | CSS utility framework (build time) |
| `vite`, `@vitejs/plugin-react` | `^8.3.5`, `^6.1.2` | MIT | Frontend bundler (build time) |
| `typescript` | `~7.0.2` | Apache-2.0 | TypeScript compiler (build time) |
| `@types/d3-geo`, `@types/node`, `@types/react`, `@types/react-dom`, `@types/topojson-client` | `^3.1.1`, `^24.19.2`, `^19.3.0`, `^19.3.0`, `^3.1.5` | MIT | TypeScript type definitions (dev) |
| `oxlint` | `^1.89.0` | MIT | Static JavaScript/TypeScript linter (dev) |
| `@playwright/test` | `^1.65.1` | Apache-2.0 | End-to-end browser test runner (dev) |
| `electron`, `electron-builder` | `^45.2.1`, `^26.18.0` | MIT | Optional desktop wrapper packaging (dev) |

---

## 4. Detection Content: Sigma Rules and the Detection Rule License (DRL) 1.1

The rules in `rules/` are written for this project. Any rule adapted from the SigmaHQ repository (`https://github.com/SigmaHQ/sigma`) is used under the Detection Rule License (DRL) 1.1 (`https://github.com/SigmaHQ/Detection-Rule-License`), which requires that the original authors stay credited: such a rule keeps its `author:` line and a `references:` link to its source, and declares `license: DRL-1.1`. `scripts/license-hygiene.py` enforces this in CI. Wazuh rules and decoders (GPLv2) are not used; see [`docs/legal/CLEAN_ROOM_POLICY.md`](docs/legal/CLEAN_ROOM_POLICY.md).

---

## 5. Infrastructure Images & External Runtimes Referenced in Deployment Manifests

- **ClickHouse Server (`clickhouse/clickhouse-server:24.3-alpine` in `docker-compose.yml`, `deploy/helm/tum-opensiem/values.yaml`, `deploy/docker-sandbox/single-node/docker-compose.yml`, and deployment generator templates; `clickhouse/clickhouse-server:24.8` in CI):** Licensed under Apache License, Version 2.0 (`Apache-2.0`). External container runtime; not bundled or compiled into `.NET` binaries.
- **PostgreSQL (`postgres:16-alpine` in `deploy/docker-sandbox/single-node/docker-compose.yml`, `tests/staging-e2e/docker-compose.staging-e2e.yml`, and CI; optional control-plane persistence via `Npgsql`):** Licensed under the PostgreSQL License (`PostgreSQL`). External container/service runtime.
- **Redis (`redis:7-alpine` in `deploy/docker-sandbox/single-node/docker-compose.yml`; `redis:7.2-alpine` in generated clustered deployment templates):** External cache/session broker container, not bundled or compiled in. In `deploy/docker-sandbox/single-node/docker-compose.yml`, `tum-app-cache` (`redis:7-alpine`) starts by default and `tum-siem-server` waits for it to be healthy (`service_healthy`). `redis:7.2-alpine` is licensed under the 3-Clause BSD License (`BSD-3-Clause`); the floating `redis:7-alpine` tag resolves to Redis `7.4+`, which is dual-licensed under the source-available RSALv2 / SSPLv1 (not OSI open source).
- **Redpanda (`docker.redpanda.com/redpandadata/redpanda:v24.1.2` in optional Tier-2/Tier-3 generated deployment templates):** Redpanda Community Edition is **source-available under the Business Source License 1.1 (BSL 1.1)**, not an OSI-approved open-source license (converting to `Apache-2.0` on its Change Date). It is an optional external container generated on demand in deployment templates, not bundled with or compiled into TUM-OpenSIEM.
- **BusyBox (`busybox:1.36` in `docker-compose.yml`, `deploy/docker-sandbox/single-node/docker-compose.yml`, and test compose stacks):** Licensed under `GPL-2.0-only`. Required one-shot external init container (`ledger-permissions` / `worm-permissions`) to set volume ownership (`tum-siem-appliance` in the root `docker-compose.yml` and `tum-siem-server` in `deploy/docker-sandbox/single-node/docker-compose.yml` depend on it completing successfully); not bundled or linked into TUM-OpenSIEM.
- **Ollama (`ollama/ollama:latest` in optional `local-ai` sandbox profile; `ollama/ollama:0.5.7` in `tests/staging-e2e/docker-compose.staging-e2e.yml`):** Licensed under the MIT License (`MIT`). Optional external local-LLM container (individual downloaded models carry their own licenses).
- **Container Base & Build Images (`Dockerfile`, `deploy/docker-sandbox/single-node/`):** `mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim`, `mcr.microsoft.com/dotnet/aspnet:8.0-bookworm-slim`, `node:22-alpine`, and `alpine:3.20` (one-shot certificate generator). Local QA and lab stacks under `tests/` additionally reference external test/simulator containers (`quay.io/keycloak/keycloak:26.0`, `eclipse-mosquitto:2`, `cturra/ntp`, `ghcr.io/shopify/toxiproxy:2.9.0`, `nginx:1.27-alpine`, `node:20-alpine`, and `mcr.microsoft.com/dotnet/sdk:8.0-noble` with `bpftrace`).

---

## 6. License Compatibility

All bundled and linked runtime dependencies—across the `.NET` projects (`Tum.Log`, `Tum.Siem.*`) and `Tum.Siem.Web` runtime packages—are under permissive licenses (`MIT`, `Apache-2.0`, `ISC`, and `PostgreSQL`) that are compatible with `AGPL-3.0-or-later` for the core platform and, for `Tum.Log` (`MIT` and `Apache-2.0` dependencies), with `Apache-2.0`.

Exceptions and non-bundled boundaries noted from the manifests and lockfiles:

- **Frontend build-time & desktop-packaging dev dependencies (`Tum.Siem.Web/package-lock.json`):** `lightningcss` (transitive build-time CSS compiler pulled in by `@tailwindcss/vite` / `tailwindcss`) is licensed under `MPL-2.0` (weak file-level copyleft; runs only at build time and is not bundled into compiled output). Optional desktop packaging (`electron` / `electron-builder`) brings in Chromium and Node.js runtime components governed by Electron's own third-party notices, along with dev-only packaging utilities under permissive/public-domain licenses (`BSD-2-Clause`, `BSD-3-Clause`, `0BSD`, `BlueOak-1.0.0`, `Python-2.0`, `WTFPL`).
- **External container images (not bundled or linked):** External containers referenced in deployment manifests include non-permissive or source-available software that runs out-of-process: `redis:7-alpine` (`RSALv2` / `SSPLv1` on Redis `7.4+`, source-available; started by default and awaited as a healthy dependency in `deploy/docker-sandbox/single-node/docker-compose.yml`), `busybox:1.36` (`GPL-2.0-only`; required one-shot volume-ownership init container in `docker-compose.yml` and `deploy/docker-sandbox/single-node/docker-compose.yml`), and optional Redpanda Community Edition (`BSL 1.1`, source-available; generated on demand in Tier-2/Tier-3 deployment templates).
- **Detection content (`rules/`):** Any future rule adapted from SigmaHQ is governed by `DRL-1.1` attribution terms separately from compiled code.
