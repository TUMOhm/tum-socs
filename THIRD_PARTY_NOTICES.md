# Third-Party Notices and Attribution

TUM-OpenSIEM (`TUMOhm/tum-socs`) bundles, links, or references the following third-party software packages. License identifiers below reflect package metadata in project manifests (`*.csproj` and `Tum.Siem.Web/package.json`) and infrastructure deployment definitions.

## 1. Repository License Split

| Component | License | Location |
| :--- | :--- | :--- |
| Core SIEM Platform (`Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `Tum.Siem.Agent`, `Tum.Siem.Web`) | GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`) | [`LICENSE`](LICENSE) |
| `Tum.Log` Logging SDK (`Tum.Log/`) | Apache License, Version 2.0 (`Apache-2.0`) | [`Tum.Log/LICENSE`](Tum.Log/LICENSE) |

---

## 2. .NET NuGet Dependencies (`Tum.Log`, `Tum.Siem.*`, `tests/Tum.Log.Tests`)

| Package | Declared Version(s) | License | Notes |
| :--- | :--- | :--- | :--- |
| `Microsoft.Extensions.*` (`Configuration`, `Configuration.Abstractions`, `Configuration.Binder`, `DependencyInjection`, `DependencyInjection.Abstractions`, `Hosting.Abstractions`, `Http`, `Logging`, `Logging.Abstractions`, `Options`, `Options.ConfigurationExtensions`) | `5.0.0`, `5.0.2`, `8.0.0`, `8.0.1`, `8.0.2`, `10.0.0` | MIT | Microsoft .NET extensions |
| `System.IO.Pipelines` | `8.0.0` | MIT | High-performance streaming I/O |
| `System.IdentityModel.Tokens.Jwt` | `8.1.2` | MIT | JWT creation and signature validation |
| `Npgsql` | `8.0.6` | PostgreSQL License | PostgreSQL ADO.NET driver |
| `DuckDB.NET.Data.Full` | `1.5.6.1` | MIT | DuckDB .NET bindings (embeds DuckDB engine) |
| `AWSSDK.EC2` | `4.1.6` | Apache-2.0 | AWS SDK for .NET EC2 client |
| `MaxMind.GeoIP2` | `5.2.0` | Apache-2.0 | MaxMind GeoIP2 database reader |
| `Swashbuckle.AspNetCore` | `6.6.2` | MIT | OpenAPI / Swagger UI generation |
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
| `tailwindcss`, `@tailwindcss/vite` | `^4.3.3` | MIT | CSS utility framework (build time) |
| `vite`, `@vitejs/plugin-react` | `^8.3.5`, `^6.1.2` | MIT | Frontend bundler (build time) |
| `typescript` | `~7.0.2` | Apache-2.0 | TypeScript compiler (build time) |
| `oxlint` | `^1.89.0` | MIT | Static JavaScript/TypeScript linter (dev) |
| `electron`, `electron-builder` | `^45.2.1`, `^26.18.0` | MIT | Optional desktop wrapper packaging |

---

## 4. Detection Content: Sigma Rules and the Detection Rule License (DRL) 1.1

The rules in `rules/` are written for this project. Any rule adapted from the SigmaHQ repository (`https://github.com/SigmaHQ/sigma`) is used under the Detection Rule License (DRL) 1.1 (`https://github.com/SigmaHQ/Detection-Rule-License`), which requires that the original authors stay credited: such a rule keeps its `author:` line and a `references:` link to its source, and declares `license: DRL-1.1`. `scripts/license-hygiene.py` enforces this in CI. Wazuh rules and decoders (GPLv2) are not used; see [`docs/legal/CLEAN_ROOM_POLICY.md`](docs/legal/CLEAN_ROOM_POLICY.md).

---

## 5. Infrastructure Images & External Runtimes Referenced in Deployment Manifests

- **ClickHouse Server (`clickhouse/clickhouse-server:24.8-alpine` / Docker Compose / Helm):** Licensed under Apache License, Version 2.0 (`Apache-2.0`). Not compiled into `.NET` binaries; deployed externally when configured.
- **PostgreSQL (optional control-plane persistence via `Npgsql`):** Licensed under the PostgreSQL License.
- **Redpanda (optional Tier-2/Tier-3 streaming deployment manifests):** External container dependency generated on demand in deployment templates.
