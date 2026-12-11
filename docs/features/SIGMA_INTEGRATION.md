# Sigma Rule Integration & Rule Lifecycle (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`SigmaController.cs`](../../Tum.Siem.Server/Controllers/SigmaController.cs), `SigmaRuleLoaderService.cs`, `SigmaRuleEngine.cs`, `rules/`

---

## 1. Built-In Rule Corpus (`22` Baseline Rules)

The repository ships **22 baseline YAML rules** under `rules/` (including 2 Sigma v2 temporal `event_count` and `value_count` correlation rules handled by `SigmaCorrelationEngine`):
- `rules/web/` — Web exploitation, SQLi, XSS, SSRF, Path Traversal
- `rules/execution/` — Suspicious PowerShell remote download cradles, reverse shells, Office spawning cmd
- `rules/credential_access/` — LSASS dumping / Mimikatz, Kerberoasting
- `rules/identity/` — High-frequency brute-force authentication failures, AD trust enumeration
- `rules/ransomware/` — Windows Security Event Log tampering/clearing (`wevtutil` / `vssadmin`)
- `rules/exfiltration/` — DNS tunneling, AI prompt injection / credential exfiltration probes
- `rules/web_post_exploit/` — shell spawned by a web server, PHP-FPM or Java process (high; needs `ParentImage`: Windows 4688 or a Linux process-lineage source, since auditd gives only the parent pid), shell run as a web service account without a known parent (medium lead; PHP `mail()`, CMS cron and plugins are documented false positives), JVM exploit primitives in Java logs (JNDI, Spring4Shell binding, SpEL/OGNL runtime calls, TemplatesImpl, ysoserial), Java exception bursts (≥ 10 per process — application, host and pid — within 2 minutes), PHP scripts written to upload/media/cache/temp directories (FIM, double extensions included)

### Field names

Besides the `TumLogEntry` columns (`EventName`, `CommandLine`/`payload`, `ClientIp`, `RequestPath`, `HttpMethod`, `StatusCode`, `UserId`, ...), `SigmaFieldMap` resolves five fields from `TumLogEntry.Attributes`: `ParentImage` (`parent_image`, `ParentProcessName`), `Image` (`process_name`, `NewProcessName`), `DestinationIp` (`dst_ip`), `DestinationPort` (`dst_port`), `BytesReceived` (`bytes_received`), `Hostname` (`host`, `computer`) and `ProcessId` (`pid`). They compare as text and are null when the entry lacks them. The event query language accepts the same fields as `parent:`, `image:`, `dstip:`, `dstport:` and `bytesreceived:`.

---

## 2. Dynamic Custom Rules & Sandbox Testing (`SigmaController`)

| Action | Route | Permission Policy | Persistence |
| :--- | :--- | :--- | :--- |
| **List Rules + MITRE Mapping** | `GET /api/sigma/rules` | `rules:read` | Returns built-in (`standard`) and custom rules with `enabled` state |
| **Sandbox Dry-Run Test** | `POST /api/sigma/rules/test` | `rules:read` | Evaluates raw log or fields against compiled rules & computes risk **without persisting to WORM** |
| **Create / Upload Custom Rule** | `POST` endpoints on `SigmaController` | `rules:write` | Persists validated YAML into `{StorageDirectory}/custom_rules/{id}.yml` and reloads engine |
| **Enable / Disable Rule** | Toggle endpoints on `SigmaController` | `rules:write` | Persists toggle state in `{StorageDirectory}/rule_states.json` across restarts |
| **Delete Custom Rule** | `DELETE` endpoint on `SigmaController` | `rules:delete` | Removes rule from engine immediately; if deleting the `.yml` file fails, `DeleteRule` logs a warning and returns `true` (check warnings so leftover artifacts do not reload on restart). |
| **External Rule Report / Reload / Import** | `GET /api/sigma/external/report`, `POST /api/sigma/external/reload`, `POST /api/sigma/external/import` | `rules:write` | Loads external `.yml`/`.yaml`/`.zip` rules at runtime with compatibility validation, ReDoS guard, logsource bucketing, deterministic built-in ID precedence, DRL-1.1 attribution warnings, and atomic engine rebuilds. See [SIGMA_EXTERNAL_LOADER.md](SIGMA_EXTERNAL_LOADER.md). |

---

## 3. Adaptive Logsource Alias Map & Global-Bucket Products (`SigmaEngineConfigController`)

- **Status:** `IMPLEMENTED`
- **Code References:** [`SigmaEngineOptions.cs`](../../Tum.Log/Core/Models/Sigma/SigmaEngineOptions.cs), [`SigmaLogsourceRoutingConfig.cs`](../../Tum.Log/Core/Models/Sigma/SigmaLogsourceRoutingConfig.cs), [`SigmaLogsourceIndex.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaLogsourceIndex.cs), [`SigmaRuleEngine.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaRuleEngine.cs), [`TenantSigmaRuleEngine.cs`](../../Tum.Siem.Infrastructure/Tenancy/TenantSigmaRuleEngine.cs), [`SigmaEngineConfigService.cs`](../../Tum.Siem.Infrastructure/Detection/SigmaEngineConfigService.cs), [`SigmaEngineConfigController.cs`](../../Tum.Siem.Server/Controllers/SigmaEngineConfigController.cs)
- **Tests:** [`SigmaLogsourceRoutingTests.cs`](../../tests/Tum.Log.Tests/SigmaLogsourceRoutingTests.cs)

### Routing Semantics & Validation Rules

- **1-Hop Flat Alias Map (`logsourceAliases`):** Maps alias strings to canonical lowercase values across `product`, `service`, and `category` during both rule indexing and event lookup (for example, `k8s -> kubernetes` lets rules tagged `product: k8s` match events tagged `product: kubernetes`, and vice versa). Multiple aliases may fan in to the same canonical value (`k8s -> kubernetes`, `kube -> kubernetes`).
- **Strict Validation (All-or-Nothing):**
  - Canonicalizes all entries via `Trim().ToLowerInvariant()`.
  - Rejects empty/whitespace values, control characters, the reserved wildcard `*`, duplicate keys after lowercase normalization, self-maps (`a -> a`), cycles (`a -> b -> a`), and multi-hop chains (any alias whose target is itself an alias key, e.g. `a -> b`, `b -> c`).
  - Enforces immutable boot-time hard caps from `Sigma:Engine` (`MaxLogsourceAliases` default `256` / max `4096`, `MaxGlobalBucketProducts` default `64` / max `512`, `MaxLogsourceValueLength` default `64` / max `256`). Runtime edits cannot exceed these boot-time caps.
- **Extra Global-Bucket Products (`globalBucketProducts`):** Built-in `product: tumlog` (always kept global even if `tumlog` is aliased) and untyped rules always enter the Global Bucket so baseline rules are never skipped. Operators can configure additional products that also evaluate globally without rebuilding code.
- **Atomic Snapshot Swap, Multi-Tenancy & Multi-Replica Sync:** Every configuration update rebuilds the immutable `SigmaLogsourceIndex` and publishes a single atomic snapshot reference so concurrent ingestion evaluations never observe a partial or torn index. Under `TenantSigmaRuleEngine`, updates propagate to every active tenant engine and seed newly created tenant engines under the catalog lock. When backed by shared PostgreSQL (`IControlPlaneStore`), `SigmaEngineConfigSyncWorker` and config reads automatically synchronize committed revisions across replicas without restarts.

### Boot Defaults & Persistence

- **Boot Defaults (`appsettings.json` / environment variables):** Bound from `Sigma:Engine` (`Sigma:Engine:Mode`, `Sigma:Engine:ForceAuditLinear`, `Sigma:Engine:HybridLinearThreshold`, `Sigma:Engine:GlobalBucketWarningThreshold`, `Sigma:Engine:EnableKeywordPrefilter`, `Sigma:Engine:MaxLogsourceAliases`, `Sigma:Engine:MaxGlobalBucketProducts`, `Sigma:Engine:MaxLogsourceValueLength`, `Sigma:Engine:LogsourceAliases:*`, `Sigma:Engine:GlobalBucketProducts:*`). Invalid boot defaults or out-of-range caps fail closed at startup.
- **Zero-config defaults:** with no `Sigma:Engine` settings the engine starts in `Hybrid` mode with `HybridLinearThreshold` 100 (linear evaluation up to 100 rules, logsource index above), `GlobalBucketWarningThreshold` 25 and the Aho-Corasick pre-filter on; `product: tumlog` is always in the global (always evaluated) bucket. The shipped `Tum.Siem.Server/appsettings.json` states the same values, and `SigmaGuidedSetupTests.cs` asserts both the in-code and the shipped values. Condition cost ordering and the required-field bitmask are always on (not configurable) and covered by `SigmaAdaptiveCoreTests.cs`. Existing deployments keep their persisted runtime configuration; only an unconfigured engine picks up the new threshold. This open-source edition has no two-tier evaluation mode and no tier-2 interval setting.
- **Durable Two-Phase Audited Persistence & Startup Recovery:** Runtime edits persist to PostgreSQL (`system_settings`, key `sigma.engine.config`) via `IControlPlaneStore`, or atomically to `{StorageDirectory}/sigma_engine_config.json` when PostgreSQL is not configured. Mutations stage a pending record preserving the last committed value, seal the WORM audit entry, and then commit the new revision — interrupted or canceled edits before audit completion are never activated on restart, and failed first writes roll back absence in PostgreSQL and file storage. Persisted configuration is restored in `UseSiemPipeline()` before rules are loaded; if the store or fallback file is temporarily unavailable at startup, `SigmaEngineConfigSyncWorker` retries in the background, applies the persisted routing once storage recovers, and rebuilds correlation windows from sealed history. If a persisted record violates tightened boot-time caps or omits/mismatches `schemaVersion`, it is rejected and validated boot defaults remain active.

### REST API Reference (Platform Administrator-Only, Fail-Closed)

All routes enforce the `Administrator` role (`[Authorize(Roles = "Admin")]`), granular permission policies (`settings:read` / `settings:manage`), and the default platform tenant guard (`PlatformOnly()`). Unauthenticated callers receive `401 Unauthorized`; non-administrators (even with delegated settings permissions) and non-platform tenant administrators receive `403 Forbidden`. Request payload caps are derived from the absolute boot-time hard caps so valid exports at maximum supported caps always round-trip cleanly. Every mutation writes a WORM `AuditTrail` entry (`SIGMA.ENGINE.CONFIG_UPDATED` or `SIGMA.ENGINE.CONFIG_IMPORTED`) containing the actor and an old/new diff summary; persistence or WORM audit failures fail closed with `503 Service Unavailable` without mutating the live engine.

| Action | Route | Permission Policy | Status Codes | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Get Active Config & Caps** | `GET /api/sigma/engine/config` | `Administrator` + `settings:read` | `200`, `401`, `403`, `503` | Returns `logsourceAliases`, `globalBucketProducts`, `builtInGlobalBucketProducts` (`["tumlog"]`), boot-time `limits`, `source` (`defaults` or `persisted`), `updatedAtUtc`, and `updatedBy`. |
| **Update Config** | `PUT /api/sigma/engine/config` | `Administrator` + `settings:manage` | `200`, `400`, `401`, `403`, `501`, `503` | Validates all-or-nothing (finite cap-derived body limit), stages pending, writes WORM audit (`SIGMA.ENGINE.CONFIG_UPDATED`), commits, and atomically swaps index snapshots. |
| **Export Config JSON** | `GET /api/sigma/engine/config/export` | `Administrator` + `settings:read` | `200`, `401`, `403`, `503` | Downloads `sigma-engine-config.json` (`schemaVersion: 1`, `exportedAtUtc`, `logsourceAliases`, `globalBucketProducts`). |
| **Import Config JSON** | `POST /api/sigma/engine/config/import` | `Administrator` + `settings:manage` | `200`, `400`, `401`, `403`, `501`, `503` | Accepts exported JSON (`schemaVersion: 1`, both `logsourceAliases` and `globalBucketProducts` required), validates identically to update (all-or-nothing), writes WORM audit (`SIGMA.ENGINE.CONFIG_IMPORTED`), commits, and swaps snapshots. |

Example `PUT /api/sigma/engine/config` payload:

```json
{
  "logsourceAliases": {
    "k8s": "kubernetes",
    "kube": "kubernetes",
    "kube_api": "kube-apiserver"
  },
  "globalBucketProducts": [
    "corp_edr"
  ]
}
```

A `PUT` may also send `addAlias` (`{ "from": ..., "to": ... }`, the dry-run shape): the server merges that one alias into the map it holds under its write lock (or into `logsourceAliases` when both are sent), so adding an alias never drops one another administrator saved after the caller last read the config. Each such addition is audited like any other update.

The same `PUT`/import payloads also accept `mode` (`Hybrid`, `Indexed`, `Linear`, `ForceAuditLinear`), `forceAuditLinear`, `hybridLinearThreshold` and `globalBucketWarningThreshold`; they are validated, persisted, audited and restored like the alias map. `GET` additionally returns `effectiveMode` and live `bucketStats`.

## 4. Sandbox Test & Explain Trace & Dry-Run Impact Preview

Both endpoints are off the ingestion path: ingestion never calls the tracer, and neither the pasted log nor the trace or preview result is persisted. Like other `/api/sigma` mutations, each `POST` is still request-audited: the web audit trail mirrors actor, route and status metadata (not the request body) into the WORM ledger.

| Action | Route | Permission Policy | Notes |
| :--- | :--- | :--- | :--- |
| **Explain** | `POST /api/sigma/explain` | `rules:write` (stored event lookup also needs `logs:read`) | Body: exactly one of `rawLog` (max 32 KiB) or `eventId`, optional `ruleId`, `maxRules` (cap 200, default 100), `timeoutMs` (max 5000). Returns the decoder, logsource/alias, required-field and condition stages; `truncated` is set when the rule cap or timeout stops the trace. |
| **Dry-run** | `POST /api/sigma/engine/config/dry-run` | `Administrator` + `settings:read` | Same fields as `PUT` plus `addAlias` and an optional `rawLog`/`eventId`. Returns before/after bucket counts and, for an event, the rules that would newly match. Evaluates every candidate rule under the time budget; if that budget is exceeded the event impact is omitted. Persists nothing. |

Alias suggestions are emitted only on a logsource miss and only when the target already exists in the loaded rules: an exact match after removing `-`, `_`, `.` and spaces (when unambiguous), or an entry of a small built-in synonym list (for example `k8s` to `kubernetes`). There is no fuzzy matching. Applying a suggestion is an ordinary audited `PUT /api/sigma/engine/config` carrying only that `addAlias`.

The Settings (system tab) and Detection Rules pages expose this as three presets (Balanced = Hybrid, Maximum Accuracy = ForceAuditLinear, High Throughput = Indexed), a collapsed Advanced editor, a bucket health banner and the Test & Explain panel. The trace re-implements condition evaluation for diagnostics; a test checks it against the engine for every shipped rule.

### Guided setup: unmapped logsource health

Detection settings open on three preset cards (Balanced is recommended and the default); the Advanced engine tuning editor stays collapsed. A card is highlighted only when every value it defines (effective mode, hybrid threshold, global-bucket warning threshold) equals the live value; any edit in the Advanced editor, and any other combination such as plain `Linear` mode, shows `Custom`.

| Action | Route | Permission Policy | Notes |
| :--- | :--- | :--- | :--- |
| **Logsource health** | `GET /api/sigma/external/logsource-health` | `rules:read` | Read-only. Returns `unmapped` (`totalValues`, `totalRules`, `truncated`, `maxItems`, `items` and `suggestions`, both capped at 50), `quarantinedRuleCount` (rules the last startup scan, reload or import rejected as incompatible) and `hasIssues`. |

- **Unmapped value:** a `logsource.product`, `service` or `category` of a loaded detection rule that no built-in decoder emits (`SigmaDecoderLogsourceContract`) and that no configured alias resolves to a known value. The built-in `tumlog` product and configured global-bucket products are not misses. Correlation rules are skipped.
- **Informational only:** loading or bulk-importing rules never creates an alias or changes routing; the report is computed on request from the loaded rules and the active routing.
- **Suggestions come from a strict allowlist** (`SigmaLogsourceSynonymAllowlist`, also used by Explain), for example `k8s` and `kube` to `kubernetes`, `win` to `windows`, `ssh` to `sshd`. Matching is exact on the lowercase value: a near-miss spelling such as `k8ss` or `kubernets` gets no suggestion, and neither does a synonym whose target no decoder emits, a key that already has an alias, or an alias the 1-hop and cap validation would reject.
- **Impact preview and apply:** each suggestion shows how many rules would newly route, read from the existing dry-run (`addAlias`, nothing persisted). Applying it is the ordinary `PUT /api/sigma/engine/config` with only that `addAlias` (platform administrator, validation, WORM audit).
- **Alert banner:** the Settings (system tab) and Detection Rules pages show an alert whenever an unmapped value or a quarantined rule exists, with a link to Test & Explain; it is hidden for users without `rules:read`.

## 5. Aho-Corasick Keyword Pre-Filter (`SigmaKeywordPrefilter`)

- **Status:** `IMPLEMENTED`
- **Code References:** [`SigmaKeywordPrefilter.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaKeywordPrefilter.cs), [`AhoCorasickAutomaton.cs`](../../Tum.Log/Infrastructure/Text/AhoCorasickAutomaton.cs) (shared with the decoder-pack [`AhoCorasickRouter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/AhoCorasickRouter.cs)), [`SigmaRuleEngine.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaRuleEngine.cs), [`SigmaEngineOptions.cs`](../../Tum.Log/Core/Models/Sigma/SigmaEngineOptions.cs)
- **Tests:** [`SigmaKeywordPrefilterTests.cs`](../../tests/Tum.Log.Tests/SigmaKeywordPrefilterTests.cs) (equivalence, fuzz, option toggle), [`SigmaPrefilterBenchmarkTests.cs`](../../tests/Tum.Log.Tests/SigmaPrefilterBenchmarkTests.cs) (opt-in benchmark)

### How it works

- **Compile-time extraction:** for each rule, the condition is reduced to a conjunction of clauses; each clause is a set of alternative literals of which at least one must occur in the event. Literals come only from provably necessary positive conditions (AND-ed `contains`, `startswith`, `endswith`, equality, and `all`/OR value lists, which become alternatives). A rule whose condition has an OR or NOT path without a required literal, or whose selections use regex/CIDR/numeric/other non-literal matching only, gets no keywords and is always a candidate.
- **One automaton per snapshot:** all clause literals are compiled into a single case-insensitive Aho-Corasick automaton that is part of the immutable engine snapshot. Case folding is sound with respect to `StringComparison.OrdinalIgnoreCase` (any two characters equal under it fold identically), so the pre-filter may admit extra candidates but never drops a rule the linear engine would match.
- **Evaluation:** the automaton scans the relevant field values once, producing candidate rules; the engine then evaluates only candidates plus keyword-less rules, combined with logsource bucket pruning (Hybrid above `HybridLinearThreshold`, and Indexed). Linear and `ForceAuditLinear` modes never use the pre-filter.
- **Option:** `Sigma:Engine:EnableKeywordPrefilter` (default `true`). Toggling it rebuilds the snapshot atomically together with the rules, so concurrent evaluations see either the old or the new snapshot, never a mix.

### Verification

Equivalence tests compare Linear against pre-filtered Hybrid/Indexed for generated rules and events (NOT/OR conditions, modifiers, null fields, Unicode, case variations) and for the built-in rule corpus, asserting identical match sets. The reproducible 3,000-rule benchmark is documented in [SIGMA_3000_PREFILTER_RESULTS.md](../benchmarks/SIGMA_3000_PREFILTER_RESULTS.md), including the hardware/OS/.NET disclosure and the exact reproduce command. It is a single-machine local in-memory micro-benchmark, not a production throughput claim (see [EI_VS_RULE5.md](../benchmarks/EI_VS_RULE5.md)).
