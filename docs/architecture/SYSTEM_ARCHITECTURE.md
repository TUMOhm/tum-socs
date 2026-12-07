# System Architecture (`IMPLEMENTED`)

- **Status:** `IMPLEMENTED` (automated enforcement via [`tests/Tum.Log.Tests/CleanArchitectureTests.cs`](../../tests/Tum.Log.Tests/CleanArchitectureTests.cs))
- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [AGENTS.md](../../AGENTS.md)

---

## 1. Clean Architecture Layer Topology

`Tum.Siem.*` enforces strict inward dependency direction (`Server -> Infrastructure -> Application -> Domain`), operating alongside the standalone `Tum.Log` SDK, `Tum.Siem.Agent`, and `Tum.Siem.Web`.

```mermaid
flowchart TB
    WEB["Tum.Siem.Web (React 19 + Vite 8 + Electron)"]
    AGENT["Tum.Siem.Agent (Standalone Endpoint Agent)"]

    subgraph Server["Tum.Siem.Server (Thin Presentation & Composition Root)"]
        CTRL["Controllers (29 APIs) / AuthHandler / Middleware / Cli"]
    end

    subgraph Infra["Tum.Siem.Infrastructure (Adapters & Hosting)"]
        SERVICES["Bounded-Context Implementations / SyslogListenerService / ColumnarReplicationService"]
        PG["PostgresControlPlaneStore (Npgsql)"]
        DI["AddSiemInfrastructureLayer"]
    end

    subgraph App["Tum.Siem.Application (Ports & Contracts)"]
        PORTS["Ports/* (I* Service & IControlPlaneStore Interfaces)"]
        CONTRACTS["Contracts/* (Commands & Results)"]
    end

    subgraph Domain["Tum.Siem.Domain (Pure Core)"]
        ENT["Entities/* / Authorization/SiemPermissions / Configuration/*Options"]
    end

    subgraph Sdk["Tum.Log (Standalone Compliance & Ingestion SDK)"]
        LOG["RingBuffer, Decoders, TumPiiSanitizer, SigmaRuleEngine, TamperProofLogChain, ClickHouse/DuckDB"]
    end

    WEB -->|HTTPS / JSON REST| CTRL
    AGENT -->|X-Agent-Token HTTP or HTTPS| CTRL
    CTRL --> PORTS
    CTRL --> ENT
    CTRL --> DI
    SERVICES --> PORTS
    SERVICES --> PG
    SERVICES --> LOG
    PORTS --> ENT
    PORTS --> LOG
    ENT --> LOG
```

---

## 2. Project Responsibility Boundaries

| Project | Allowed Dependencies | Owns | Strictly Forbidden |
| :--- | :--- | :--- | :--- |
| **`Tum.Siem.Domain`** | `Tum.Log` | Bounded-context entities (`Entities/*`), `SiemPermissions` (39 permissions), options (`SiemServerOptions`, `ClickHouseStorageOptions`, `SyslogListenerOptions`, `ControlPlanePersistenceOptions`). | `Application`, `Infrastructure`, `Server`, `AspNetCore`, `Npgsql`, `HttpClient`, DI packages. |
| **`Tum.Siem.Application`** | `Tum.Siem.Domain`, `Tum.Log` | Pure contracts (`Contracts/*`) and `I*` ports (`Ports/*`, `Ports/Persistence/IControlPlaneStore`). | Concrete `Infrastructure` classes, `Server` DTOs, `AspNetCore`, `Npgsql`, non-interface types under `.Ports`. |
| **`Tum.Siem.Infrastructure`** | `Tum.Siem.Application`, `Tum.Siem.Domain`, `Tum.Log` | Service implementations grouped by context (`Audit`, `Detection`, `Endpoint`, `Identity`, `Ingestion`, `Operations`), `PostgresControlPlaneStore`, `SyslogListenerService`, `ColumnarReplicationService`, `DependencyInjection.cs`. | `Tum.Siem.Server`, `Microsoft.AspNetCore.*`. |
| **`Tum.Siem.Server`** | All `Tum.Siem.*` + `Tum.Log` | Thin Web API (`Controllers/`, `Middleware/`, `Authentication/`, `DTOs/`, `Extensions/`, `Cli/LedgerCommand.cs`, `Program.cs`, `wwwroot/`). | Concrete `Infrastructure` injections in Controllers/Middleware/AuthHandlers; **NO `.cs` files** under `Services/`, `Persistence/`, `Models/`, `Authorization/`, `Configuration/`. |
| **`Tum.Log`** | Minimal BCL + `DuckDB.NET.Data.Full` (opt-in) | Core log ingestion, decoding, PII redaction, Sigma evaluation, WORM ledger, ClickHouse adapter & query translator. | Any dependency on `Tum.Siem.*`. |
| **`Tum.Siem.Agent`** | Standalone BCL | Endpoint heartbeat, host metrics, SHA-256 FIM, log tailing (`IsAotCompatible=true`). | Server/ASP.NET dependencies. |

---

## 3. Automated Architecture Guardrails (`IMPLEMENTED`)

`CleanArchitectureTests` executes on every `dotnet test` locally and in GitHub Actions (`Build & Test (.NET 8.0 LTS)`):
1. Enforces a forbidden-prefix denylist on `DomainAssembly` (rejects outer layers, `AspNetCore`, `Npgsql`, `System.Net.Http`, JWT, and DI assembly prefixes).
2. Enforces a forbidden-prefix denylist on `ApplicationAssembly` (`Infrastructure`, `Server`, `AspNetCore`, `Npgsql`, `System.Net.Http`, JWT, DI), verifies dependency on `Tum.Siem.Domain`, and requires all public types under `Tum.Siem.Application.Ports*` to be interfaces *(note: explicit denylist, not an exhaustive allowlist of third-party assemblies)*.
3. Verifies `InfrastructureAssembly` never references `Tum.Siem.Server` or `Microsoft.AspNetCore*`.
4. Inspects all `ControllerBase` subclasses, `Middleware`, and `Authentication` handlers to ensure constructors inject interfaces rather than `Tum.Siem.Infrastructure*` concrete classes.
5. Scans `Tum.Siem.Server/{Services,Persistence,Models,Authorization,Configuration}` and fails CI immediately if any `.cs` file reappears in legacy flat directories.
6. Transport note: `Tum.Siem.Agent/Configuration/AgentOptions.cs` defaults `ServerUrl` to `http://localhost:5000`; production agent deployments should configure `https://` to protect `X-Agent-Token` in transit.
