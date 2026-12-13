# Runtime External Sigma Rule Loader & Compatibility Validator (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`SigmaRuleCompatibilityValidator.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaRuleCompatibilityValidator.cs), [`SigmaDecoderLogsourceContract.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaDecoderLogsourceContract.cs), [`SigmaLogsourceIndex.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaLogsourceIndex.cs), [`SigmaRuleEngine.cs`](../../Tum.Log/Infrastructure/Sigma/SigmaRuleEngine.cs), [`SigmaRuleLoaderService.cs`](../../Tum.Siem.Infrastructure/Detection/SigmaRuleLoaderService.cs), [`SigmaController.cs`](../../Tum.Siem.Server/Controllers/SigmaController.cs), [`SigmaExternalReportPanel.tsx`](../../Tum.Siem.Web/src/components/rules/SigmaExternalReportPanel.tsx)

---

## 1. Overview

TUM-OpenSIEM does **not** bundle upstream SigmaHQ rule packs inside the repository. Operators load external Sigma `.yml` / `.yaml` rules at runtime through two complementary paths:

1. **Configured Folder Scan (Startup + Explicit Reload):** Point `Siem:ExternalRulesDirectory` at an operator-managed directory (such as a read-only mounted SigmaHQ volume). The loader scans `*.yml` / `*.yaml` recursively on startup and on every explicit `POST /api/sigma/external/reload`.
2. **Multipart Upload / Import API:** Upload a single `.yml` / `.yaml` file or a `.zip` archive of `.yml` / `.yaml` files via `POST /api/sigma/external/import`. Each accepted rule is persisted as one normalized `.yml` file under `{StorageDirectory}/external_rules/` so it survives restarts and reloads while preserving its YAML metadata and DRL-1.1 attribution. The stored files are not byte-for-byte copies of the upload: they use LF line endings, omit any byte-order mark, and a multi-document upload is split into one file per rule ID (the `---` separators are dropped).

Every reload, and every import that has at least one candidate rule to persist, rebuilds the engine through `ISigmaRuleEngine.ReplaceRules` (and `TenantSigmaRuleEngine.ReplaceRules` across all active tenants). Detection compilation happens off-lock and publishes a single immutable `EngineSnapshot` (rules array, `SigmaLogsourceIndex`, and correlation alias map) via one atomic reference swap, so concurrent `Evaluate()` calls never observe an empty or half-built rule set. An empty import request, or one whose files all fail prevalidation, only updates the import report and does not call `ReplaceRules`, so an import report alone does not prove that the catalog was replaced.

A rebuild publishes the catalog exactly once. When a logsource routing update lands between validation and that swap, the engine indexes the catalog under the routing current at the swap and the report is re-derived from it (bucket, normalized dimensions, routing-dependent warnings); there is no second, corrective swap, so no earlier catalog becomes visible that a failed rebuild would have to retract. In a deployment with tenant engines the swap is per engine (the service propagates the catalog to every tenant engine and atomically replaces each engine's snapshot); it is not a single commit across tenants.

Files are written before the swap, one rule file at a time, and a failure rolls the written files back. A process crash in the middle of a multi-rule import can leave the subset of rule files that had already been written; every file on disk is a complete rule, and the next startup or reload loads what exists. The import response is the record of what was accepted, so re-run an import that was interrupted.

A failed import restores the engine state captured before the import, including in-progress correlation windows (copies of the window contents, and the enabled flag of every rule), and then rolls the rule files back. Only a rebuild that reached its swap triggers that restore: a failure while persisting files or reading and validating them rolls back files only and leaves concurrent engine changes alone. After the swap the restore is whole-state, so a change made to the live engine between the swap and the failure is not preserved. The capture is also taken before the files are written, so correlation observations that ingestion completed between the capture and the swap are not in it and are lost if the import is rolled back after the swap. This is a documented limit, not a defect that is corrected later. The capture is released when the import ends, whether it succeeded or failed.

A correlation replay (startup, or deferred recovery of persisted routing) holds the evaluation gate for its whole run and remembers the ids of the events it fed into the windows for 30 seconds afterwards. Ingestion seals an event before it evaluates it, so the replay can read an event that is still on its way to a live evaluation; that live evaluation still returns the event's detections but does not observe it in the correlation windows a second time. Correlation matches the replay produced for such an event are kept with its id (same lifetime and cap) and returned once by that live evaluation, so a completion is neither lost nor counted twice. A returned correlation match is checked against the correlations that are enabled when the live evaluation runs: a correlation disabled in place (same id) after the replay is not reported. The hand-over is consumed by whichever evaluation of that event comes first, ingestion or a read path that evaluates it (Threat Hunting, MITRE views): if a reader gets there first, ingestion no longer sees the replayed completion, and if ingestion gets there first the reader's evaluation has no match for it (it is not counted twice either way). Telling the two callers apart needs an evaluator API change and is not done; the completion is delivered to exactly one of them, and the 30-second window and the caps bound the exposure. Capturing the catalog for a rollback excludes live evaluation for the whole capture, so every correlation window is copied at one event prefix. The remembered set holds only events inside the longest correlation timespan and is capped at 250,000 ids. A correlation that replaces a detection id must keep a resolvable input: a detection name never stands in for the id that was replaced, and a count correlation whose only inputs were replaced is dropped (reported as skipped). Empty entries between flow-list separators (`[a, , b]`) are rejected, and comparison values that are empty or space-padded are saved as quoted flow lists so they survive a restart.

---

## 2. Configuration & Resource Caps (`SiemServerOptions`)

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `Siem:ExternalRulesDirectory` | `""` (disabled) | Optional folder scanned recursively on startup and reload for external `.yml`/`.yaml` rules. |
| `Siem:ExternalRulesMaxFileBytes` | `524288` (512 KB) | Maximum byte size per single YAML rule file. |
| `Siem:ExternalRulesMaxFilesPerImport` | `50` | Maximum number of uploaded files per `POST /api/sigma/external/import` request. |
| `Siem:ExternalRulesMaxZipEntries` | `500` | Maximum number of `.yml`/`.yaml` rule entries allowed in a single uploaded ZIP archive. |
| `Siem:ExternalRulesMaxZipUncompressedBytes` | `10485760` (10 MB) | Maximum total decompressed UTF-8 bytes read from an uploaded ZIP archive (enforced by streaming bounded reads, not header claims). |
| `Siem:ExternalRulesMaxDirectoryFiles` | `2000` | Maximum external YAML files read and validated from `ExternalRulesDirectory` per run. It caps files read, not rules loaded (one file can hold several valid YAML documents, each a rule), and not traversal: the loader still enumerates every matching path to pick the first files in order and count the overflow, so this setting does not bound directory traversal time. |

ZIP archives are pre-validated fail-closed before any rule is persisted or loaded: any entry attempting path traversal (`..`, leading `/` or `\`, drive/colon `:`, NUL byte, or root escape) or exceeding file-size, entry-count, or decompressed byte caps rejects the entire archive with `PathTraversal` or `ArchiveCapExceeded` and leaves the live engine untouched.

---

## 3. Logsource Bucketing & Collision Precedence

During each atomic rebuild, every compiled detection rule is classified by `SigmaLogsourceBucket.Classify`:

- **Global Bucket (`global`):** Rules with no `logsource` (`product`, `service`, `category` omitted or `*`) and rules declaring `product: tumlog`. Global rules are always evaluated against tagged and untagged events so baseline rules are never skipped.
- **Scoped Buckets (`product=...|service=...|category=...`):** Rules specifying concrete non-`tumlog` logsource dimensions (for example, `product=windows|service=sysmon|category=process_creation`). Under `Sigma:Engine:Mode` = `Hybrid` (above `HybridLinearThreshold`) or `Indexed`, tagged events evaluate only the Global Bucket plus compatible scoped buckets.

**Deterministic ID Collision Resolution:**

- Built-in rules (`rules/`, `source: "standard"`) always take precedence over external rules (`source: "external"`).
- Custom rules (`source: "custom"`) also take precedence over external rules, both when registered and on every reload. One exception: a custom temporal correlation is offered to the engine together with a same-ID external rule, and the engine decides against the detections it actually compiled and the aliases it publishes. If it rejects the correlation (for example a referenced detection is absent or does not compile), the valid external rule keeps the ID and its predicate is active after the reload; the same applies to the last-good copy of a configured rule whose file is temporarily unreadable.
- Any external rule whose `id` matches a built-in rule ID (case-insensitive) or duplicates an earlier external rule in the same load batch is reported as `skipped` (`SkipCode: "IdCollision"`).

---

## 4. Compatibility Validator & Provenance Rules

`SigmaRuleCompatibilityValidator` classifies every external rule document as **`loaded`**, **`loaded-with-warnings`**, or **`skipped`** (with machine-readable `SkipCode` and human-readable `SkipReason`):

### Rejection (`skipped`) Conditions

| `SkipCode` | Trigger |
| :--- | :--- |
| `ParseError` | Empty document or malformed YAML syntax. |
| `MissingTitle` | Missing required `title:` field. |
| `MissingDetection` | Missing both `detection:` selections and `correlation:` block. |
| `RestrictedProvenance` | Carries restricted provenance tags (`tum.provenance.ai-suggested`, `tum.provenance.purple-synthesized`) that require the staged-disabled AI/purple gate. |
| `IdCollision` | Rule ID collides with a built-in rule, a custom rule, or an earlier external rule in the same batch (a custom correlation that the engine rejects does not shadow a same-ID external rule). |
| `UnsupportedModifier` | Uses a value modifier outside the supported set (`contains`, `startswith`, `endswith`, `re`, `cidr`, `all`, `base64`, `base64offset`, `windash`), conflicting modifiers, or non-exact modifier on numeric `StatusCode`. |
| `UnmappedField` | References a detection field not mapped in `SigmaFieldMap`. |
| `InvalidRegex` | Syntactically invalid regular expression under `\|re`. |
| `UnsafeRegex` | Pattern exceeds length/quantifier caps, contains catastrophic nested quantifiers / adjacent unbounded wildcards, or times out / exceeds the ReDoS safety probe budget. |
| `UnsupportedFeature` | A detection with no declared `condition`, keyword-only (fieldless) selectors, aggregation pipe `\|` conditions, `1 of` / `all of` / `near` selector wildcards, invalid CIDR/numeric values, or invalid correlation definitions. |
| `CompilationFailed` | Rule fails isolated sandbox compilation in `SigmaRuleEngine`. |
| `PathTraversal` / `ArchiveCapExceeded` / `FileSizeExceeded` | Archive or file violates security or size/count bounds. |
| `DirectoryCapExceeded` | The configured folder holds more than `ExternalRulesMaxDirectoryFiles` rule files; one entry reports how many were not loaded. |
| `DirectoryUnreadable` | The configured folder could not be fully enumerated, or its path exists but cannot be reached as a folder (only a confirmed missing folder counts as empty). Startup continues without it; a reload or import keeps the external rules already active. |
| `FileUnreadable` | A listed rule file could not be opened or read. The rules that configured file last provided stay active and keep their ID precedence. |

### Non-Fatal Warnings (`loaded-with-warnings`)

| Warning `Code` | Trigger |
| :--- | :--- |
| `UnmappedLogsource` | `logsource.product`, `service`, or `category` is not in the known decoder contract (`SigmaDecoderLogsourceContract`: products `java, kubernetes, linux, php, tumlog, windows`; services `application, audit, auditd, cef, fim, firewall, iptables, json, leef, ocsf-ai, ot-bacnet, ot-modbus, ot-mqtt, otlp, pan-os, pf, php, php-fpm, qradar, security, spring-boot, sshd, sudo, sysmon, syslog, system, systemd-journald, ufw, webserver, windows`; categories `ai_workload, application, authentication, file_event, file_modification, firewall, kubernetes_audit, network_connection, ot, process_access, process_creation, registry_event, webserver`). |
| `EmptyLogsource` | Rule omits `logsource` and is routed to the Global Bucket. |
| `MissingField` | Missing explicit `id` (assigned a deterministic content-hash ID `ext-<hash>`), `description`, `level`, or `status`. |
| `MissingAttribution` | Missing `author` or `references` (DRL-1.1 attribution check; warns instead of crashing). |
| `LicenseAttribution` | Missing `license` field or SigmaHQ-referenced external rule without `license: DRL-1.1`. |
| `RegexBacktrackingFallback` | Valid regex that passes the ReDoS probe but uses constructs unsupported by `RegexOptions.NonBacktracking` (such as lookarounds) and runs under the engine's 100 ms `RegexTimeout` guard; every accepted pattern, with or without this warning, is matched by the backtracking engine under that timeout, so a clean result is a compatibility classification and not a linear-time guarantee. |
| `UnsupportedFeatureWarning` | Stateless detection rule declares `timeframe:`, which is ignored outside Sigma v2 correlations. |

---

## 5. Admin-Only REST API & Console UI

All three endpoints enforce `[Authorize(Policy = SiemPermissions.RulesWrite)]` (Administrator-only by default, fail closed with `401 Unauthorized` / `403 Forbidden`) and log a structured summary plus per-rule skip/warning entries:

| Route | Method | Permission | Behavior |
| :--- | :--- | :--- | :--- |
| `/api/sigma/external/report` | `GET` | `rules:write` | Returns the latest `SigmaExternalLoadReport` (counts, bucket distribution, known decoder logsource contract, and per-rule outcomes/warnings). |
| `/api/sigma/external/reload` | `POST` | `rules:write` | Rescans built-in, custom, and external directories, validates compatibility, atomically rebuilds the engine, logs summary, and returns the report. |
| `/api/sigma/external/import` | `POST` | `rules:write` | Multipart upload (`files` field, `.yml`/`.yaml`/`.zip`, 5 MB request cap). Persists valid rules to `{StorageDirectory}/external_rules/`, atomically rebuilds the engine, and returns `200 OK` with the per-item report, or `400 Bad Request` with the structured report only when nothing loads and at least one item was skipped (an empty request and a request over the 200-file hard ceiling are also `400`). A partially successful import is `200 OK` even when part of it was rejected, for example one `.zip` rejected for path traversal next to a `.yml` that loaded, so callers must inspect the per-item outcomes in the report and not rely on the status alone. Every rejected attempt, including one over the controller's hard ceiling, replaces the report served by `GET /api/sigma/external/report`. |

In the web console (`SigmaRulesView.tsx` + `SigmaExternalReportPanel.tsx`), users holding `rules:write` see the last load report summary counts, expandable per-rule warnings/skip reasons, folder reload button, and `.yml`/`.zip` import button in both English and Thai (`en.json` / `th.json`).
