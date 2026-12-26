# Verified Technology Stack

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · Verified directly against `global.json`, `.csproj`, `Tum.Siem.Web/package.json`, `Dockerfile`, and `.github/workflows/`.

---

## 1. Backend & Core Runtime (`IMPLEMENTED`)

| Component | Version / Technology | Source Reference |
| :--- | :--- | :--- |
| **.NET SDK Baseline** | `.NET 8.0.428` (`rollForward: latestPatch`) | `global.json` |
| **Server Framework** | ASP.NET Core 8.0 Web API | `Tum.Siem.Server/Tum.Siem.Server.csproj` |
| **Control-Plane DB Driver** | PostgreSQL via `Npgsql` `8.0.6` (with atomic JSON fallback) | `Tum.Siem.Infrastructure/Tum.Siem.Infrastructure.csproj` |
| **Embedded Analytics Driver** | `DuckDB.NET.Data.Full` `1.5.6.1` (`PARTIAL`, opt-in in `Tum.Log`) | `Tum.Log/Tum.Log.csproj` |
| **JWT / OIDC Security** | `System.IdentityModel.Tokens.Jwt` `8.1.2` + `System.Security.Cryptography` | `Tum.Siem.Infrastructure/Tum.Siem.Infrastructure.csproj` |
| **Syslog I/O Pipelines** | `System.IO.Pipelines` `8.0.0`, `Microsoft.Extensions.Hosting.Abstractions` `8.0.0` | `Tum.Siem.Infrastructure/Tum.Siem.Infrastructure.csproj` |
| **API Docs** | `Swashbuckle.AspNetCore` `6.6.2` | `Tum.Siem.Server/Tum.Siem.Server.csproj` |
| **Testing Framework** | xUnit (`tests/Tum.Log.Tests/Tum.Log.Tests.csproj`) | `tests/Tum.Log.Tests/` |

---

## 2. Frontend & Desktop Shell (`IMPLEMENTED`)

| Component | Version / Package | Source Reference |
| :--- | :--- | :--- |
| **UI Library** | React `^19.3.1` + React DOM `^19.3.1` | `Tum.Siem.Web/package.json` |
| **Bundler & Compiler** | Vite `^8.3.5`, `@vitejs/plugin-react` `^6.1.2`, TypeScript `~7.0.2` | `Tum.Siem.Web/package.json` |
| **Styling & Icons** | Tailwind CSS `^4.3.3` (`@tailwindcss/vite`), `lucide-react` `^1.66.0` | `Tum.Siem.Web/package.json` |
| **Linter** | `oxlint` `^1.89.0` | `Tum.Siem.Web/package.json` |
| **Desktop Packaging** | Electron `^45.2.1` + `electron-builder` `^26.18.0` (`PARTIAL` release packaging) | `Tum.Siem.Web/package.json` |

---

## 3. Infrastructure, Storage & CI/CD Security (`IMPLEMENTED`)

| Component | Purpose | Source Reference |
| :--- | :--- | :--- |
| **ClickHouse** | Parameterized HTTP analytical projection (`ReplacingMergeTree`) | `Tum.Log/Infrastructure/Adapters/ClickHouse/` |
| **Docker Multi-Stage Image** | Stage 1 `node:22-alpine` → Stage 2 `dotnet/sdk:8.0-bookworm-slim` → Stage 3 `dotnet/aspnet:8.0-bookworm-slim` (`USER tumsiem` non-root) | `Dockerfile` |
| **Container & K8s Manifests** | Docker Compose & Helm v3 Chart (`deploy/helm/tum-opensiem/`) | `docker-compose.yml`, `deploy/` |
| **CI/CD Pipelines** | GitHub Actions: `.NET 8.0 LTS` build & tests, `Web` lint/typecheck/build, `Helm`/script validation | `.github/workflows/ci.yml` |
| **Security & Review Automation** | CodeQL (`csharp`, `javascript-typescript`, `actions`), Trivy (`fs`, `config`, `container`), CodeRabbit (`Primary`) | `.github/workflows/security.yml`, `.coderabbit.yaml` |
