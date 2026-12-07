# RFC: TUM-OpenSIEM — Original Architectural Concept (`RFC-SOCS-001`)

> [!NOTE]
> **Documentation Governance Calibration ([`RFC-DOCS-001`](RFC-DOCS-001.md)):**  
> This document preserves the original **Architectural Concept (`RFC-SOCS-001`)**. Several original targets (such as `.NET 10 AOT`, `50,000 EPS`, and third-party statutory certifications) represent early conceptual design goals (`PARTIAL` / `PLANNED`). Consult [`FEATURES.md`](FEATURES.md) for current code-verified implementation status.

- **Document ID:** `RFC-SOCS-001`
- **Tracking Reference:** [`TUMOhm/tum-socs#2`](https://github.com/TUMOhm/tum-socs/issues/2)
- **Status:** Historical Concept Baseline — Superseded for active implementation details by [`RFC-DOCS-001`](RFC-DOCS-001.md) & [`FEATURES.md`](FEATURES.md)
- **Current Repository License:** Core SIEM under [GNU AGPLv3](../LICENSE) · `Tum.Log` SDK under [Apache License 2.0](../Tum.Log/LICENSE)

---

## 1. Concept Motivation

Traditional enterprise SIEM platforms frequently price telemetry by daily ingest volume (`GB/day`) or events per second (`EPS`), penalizing engineering and security teams who retain complete forensic audit trails.

**TUM-OpenSIEM** was initiated as a self-hostable SIEM engineering effort focused on:
1. **Self-Hosted Open Architecture (AGPLv3 Core + Apache 2.0 SDK):** Deployable on organization-owned compute without per-GB ingest licensing limits.
2. **Low Memory & CPU Footprint:** Engineered in **.NET 8** with bounded `Channel<T>` / RingBuffer pipelines and streaming WORM JSONL serialization.
3. **Open Standards & Extensibility:** Native compatibility with **Sigma YAML** detection rules, standard **Syslog (RFC 5424/3164/5426/6587)**, **ClickHouse**, **PostgreSQL**, and an extensible decoder pipeline.
4. **Cryptographic Integrity First:** Append-only SHA-256 hash chaining with Merkle tree verification and boundary PII redaction.

---

## 2. Architectural Design Goals

| Traditional Operational Pain Point | TUM-OpenSIEM Technical Approach |
| :--- | :--- |
| **Telemetry Volume Lock-In** | Self-hosted ingestion pipeline built to decouple storage capacity from artificial per-GB quotas. |
| **Heavy JVM Footprint** | Native .NET 8 managed services (`Tum.Siem.Server`, `Tum.Log`, `Tum.Siem.Agent`) paired with columnar ClickHouse storage (`PARTIAL` live soak). |
| **Proprietary Query & Rule Silos** | Open Sigma YAML rule engine, parameterized log search, and portable `.jsonl` ledger export. |
| **Post-Breach Log Tampering** | Append-only SHA-256 chain (`HashVersion` v1/v2) and binary Merkle proofs in `TamperProofLogChain`. |
| **Complex Manual Provisioning** | Containerized `Dockerfile` + `docker-compose.yml` appliance and Helm v3 charts (`deploy/helm/tum-opensiem/`). |

---

## 3. High-Level Architectural Pipeline

```mermaid
flowchart TD
    subgraph DataSources["Log & Telemetry Sources"]
        S1["Syslog (RFC 5424 / 3164 / 5426 / 6587)"]
        S2["Host & FIM Agents (Tum.Siem.Agent)"]
        S3["HTTP / Application SDK (Tum.Log)"]
    end

    subgraph IngestionEngine["Core Pipeline (.NET 8 Clean Architecture)"]
        I1["Bounded RingBuffer Ingestor"]
        I2["PII Redaction & Sanitizer"]
        I3["Dynamic Risk Scoring (0-100)"]
    end

    subgraph StorageSecurity["Cryptographic Storage & Query"]
        L1["Tamper-Proof WORM Merkle Ledger"]
        D1["ClickHouse Columnar Store (PARTIAL)"]
        D2["DuckDB Embedded Adapter (PARTIAL)"]
    end

    subgraph DetectionIntelligence["Analytics & Threat Detection"]
        R1["Sigma Rule Engine (20 Baseline Rules)"]
        R2["MITRE ATT&CK 15-Tactic Hunting"]
        R3["Alert Dispatch & Incident Workflow"]
    end

    subgraph UserInterface["Unified Web Console"]
        UI["React 19 Web Console (Tum.Siem.Web)"]
    end

    DataSources --> IngestionEngine
    IngestionEngine --> StorageSecurity
    IngestionEngine --> DetectionIntelligence
    DetectionIntelligence --> UserInterface
    StorageSecurity --> UserInterface
```

---

## 4. Technical Extensibility Foundations

- **Open Source License:** Core modules are published under **[GNU AGPLv3](../LICENSE)**, and the standalone `Tum.Log` SDK is published under **[Apache License 2.0](../Tum.Log/LICENSE)**.
- **Sigma Rule Contributions (`IMPLEMENTED` Sandbox):** Detection signatures reside in `rules/` in standard Sigma YAML format and can be tested against raw payloads in the built-in sandbox (`POST /api/sigma/rules/test`; see [`SIGMA_INTEGRATION.md`](features/SIGMA_INTEGRATION.md) & [`FEATURES.md`](FEATURES.md)).
- **Modular Decoders & Sinks:** Clean interfaces (`Tum.Siem.Application` ports and `Tum.Log` interfaces) separate transport, decoding, ledger persistence, and query adapters.
