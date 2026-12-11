# Declarative YAML / JSON Decoder Packs (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`DecoderPackModels.cs`](../../Tum.Log/Core/Models/Decoders/DecoderPackModels.cs), [`DecoderPackParser.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackParser.cs), [`DecoderPackPrimitives.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackPrimitives.cs), [`CompiledDecoderPack.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/CompiledDecoderPack.cs), [`AhoCorasickRouter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/AhoCorasickRouter.cs), [`DecoderPackStore.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackStore.cs), [`LogDecoderPipeline.cs`](../../Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs), [`DecodersController.cs`](../../Tum.Siem.Server/Controllers/DecodersController.cs)
- **Verification Evidence:** [`DeclarativeDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/DeclarativeDecoderPacksTests.cs)

---

## 1. Overview

SOC engineers can author and hot-load custom log decoders as declarative **YAML** (`.yml` / `.yaml`) or **JSON** (`.json`) pack files without writing or recompiling a C# `ILogDecoder` class.

Declarative packs plug directly into `LogDecoderPipeline` alongside the 14 built-in C# decoders:

1. An immutable **Aho-Corasick multi-literal router** (`AhoCorasickRouter`) scans each incoming raw log line in a single `O(n)` pass over all loaded packs' `match.literals`.
2. Only matching candidate packs are tested, in deterministic **`(priority, id)`** order (lower `priority` first; exact ties broken by `id` using `StringComparer.Ordinal`).
3. Built-in C# decoders continue operating in their existing priority order (and win exact priority ties against a pack). Syslog envelope cascading (`SyslogRfcDecoder`) also cascades inner payloads to candidate packs.
4. Directory reloads perform a lock-free **atomic snapshot swap** (`DecoderPackSnapshot`), so ingestion threads never observe partial reload state. Invalid packs are skipped and reported while valid packs still load.

---

## 2. Pack Format Specification

### Top-Level Fields

| Field | Required | Type | Constraints / Notes |
| :--- | :---: | :--- | :--- |
| `id` | Yes | `string` | Unique pack identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`). Emitted as `DecoderName = "Pack:<id>"`. |
| `version` | Yes | `string` | Pack version string (max 32 chars, e.g. `"1.0.0"`). |
| `vendor` | Yes | `string` | Vendor or authoring team name (max 64 chars). |
| `name` | No | `string` | Human-readable display name (defaults to `id`). |
| `description` | No | `string` | Summary of handled log format (max 256 chars). |
| `priority` | No | `int` | Evaluation order `0..1000` (default `34`, running before generic CEF `35`, LEEF `36`, Firewall `40`, and GenericJson `85`). |
| `format` | No | `string` | Format identifier emitted in `DecodedLogResult.Format` (defaults to `"Pack-<id>"`). |
| `event_name` | No | `string` | Default normalized event name (optional; otherwise derived from `logsource` + `action` / `severity`). |
| `category` | No | `string` | Default `LogCategory` (`AuditTrail`, `SecurityThreat`, `SystemDiagnostic`, etc.). |
| `severity` | No | `string` | Default severity (`Trace`, `Debug`, `Information`, `Warning`, `Error`, `Critical`). |
| `logsource` | Yes | `object` | Canonical lowercase Sigma logsource: `product` (required), `service` (required), `category` (optional). Wildcards (`*`) are rejected. |
| `match` | Yes | `object` | Cheap literal pre-match filter: `literals` (`1..16` non-empty strings, max 128 chars each), optional `condition` (`any` default, `all`, or `starts_with`), optional `ignore_case` (`false` default), optional `exclude_literals` (`0..16` strings). |
| `parse` | Yes | `object` | Exactly one built-in parse primitive (`kv`, `cef_leef`, `delimited`, `json`, `regex`) and its bounded options. |
| `mappings` | No | `object` | Maps extracted keys (or fallback key lists) to normalized `DecodedLogResult` fields and custom `attributes` (`TumLogEntry.Attributes`). Total mappings capped at `64`. Set `keep_unmapped: false` to drop unmapped extracted keys (default `true`). |

### Supported Normalized Mapping Targets

`client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `timestamp`, `http_method`, `request_path`, `status_code`, `event_name`, `category`, `message`.

Any target under `mappings.attributes` is validated against `TumLogAttributes` key rules (`[A-Za-z0-9_.-]`, max 64 chars) and written to `TumLogEntry.Attributes` (cannot overwrite reserved `logsource.*` keys).

---

## 3. Built-In Parse Primitives

All five primitives are zero-reflection, Native-AOT-compatible, and enforce a `64`-field extraction cap and `2,048`-character value cap.

Pack files are read strictly. A pack is a single YAML document (an optional leading `---` and closing `...`); block-list items share one indentation; flow lists have no empty entries (a trailing comma is allowed) and no unquoted nested `[...]`/`{...}` collections; double-quoted values accept only the `\"`, `\\`, `\/`, `\t`, `\r` and `\n` escapes, so write regex patterns in single quotes. Attribute destinations must stay unique after trimming, a `delimited` quote must differ from its delimiter, and a `kv` delimiter must differ from every value quote character. Values are never truncated inside a UTF-16 surrogate pair.

| Primitive | Options | Behavior |
| :--- | :--- | :--- |
| `kv` | `delimiter` (default whitespace), `kv_separator` (default `=`), `quote` (default `"`), `prefix` (optional) | Span-based `key=value` scanner supporting single/double quoting and `\"`/`\\` escapes. Fails closed on unterminated quotes. |
| `cef_leef` | `variant`: `auto` (default), `cef`, `leef` | Reuses existing `CefLogDecoder` and `LeefLogDecoder` parsers, then overlays pack mappings and canonical `logsource`. |
| `delimited` | `headers` (required, `1..64` unique column names), `delimiter` (default `,`; use `"\t"` for TSV), `quote` (default `"`), `trim_fields` (default `true`), `min_columns` (default `min(2, headers.Count)`), `strict_columns` (default `false`) | Span-based RFC 4180 CSV/TSV parser supporting quoted fields and `""` escapes. Fails closed on unclosed quotes or malformed quoting. |
| `json` | *(none)* | Reuses `GenericJsonDecoder`'s bounded `JsonDocument` flattening (`MaxDepth=6`) with explicit priority extraction of mapped dotted paths (e.g. `network.source.ip`, `actor.role.name`). |
| `regex` | `pattern` (required, max 1024 chars, >= 1 named group), `ignore_case` (default `false`), `timeout_ms` (`10..250`, default `100`) | Compiled strictly with `RegexOptions.NonBacktracking` + match timeout. Rejects backreferences, lookarounds, atomic groups, and other constructs unsupported by the linear-time engine. |

---

## 4. Complete YAML Example

```yaml
id: acme-edge-fw-kv
version: "1.0.0"
vendor: Acme Security
name: Acme Edge Firewall KV
description: Parses Acme Edge Firewall key=value traffic and threat logs.
priority: 34
format: Acme-FW-KV

logsource:
  product: acme
  service: edge_firewall
  category: firewall

match:
  literals:
    - "ACMEFW"
    - "src="
  condition: all

parse:
  primitive: kv
  prefix: "ACMEFW "

mappings:
  client_ip: src
  destination_ip: dst
  source_port: spt
  destination_port: dpt
  protocol: proto
  user_id: user
  hostname: host
  action: act
  severity: sev
  timestamp: ts
  message: msg
  attributes:
    rule_id: policy
    BytesReceived: rcvd
```

JSON format uses the exact same schema (`.json` files or inline JSON sent to `POST /api/decoders/packs/validate`).

---

## 5. Configuration, Hot Reload & API

Configure pack directory loading under `Siem:DecoderPacks` in `appsettings.json` or environment variables:

```json
{
  "Siem": {
    "DecoderPacks": {
      "Directory": "decoders/packs",
      "EnableHotReload": true,
      "ReloadDebounceMs": 300
    }
  }
}
```

### REST Endpoints (`DecodersController`)

| Method & Route | RBAC Policy | Description |
| :--- | :--- | :--- |
| `GET /api/decoders/packs` | `decoders:read` | Returns loaded pack summaries, snapshot generation, directory status, and any validation errors (relative filenames only). |
| `POST /api/decoders/packs/validate` | `settings:manage` | Validates inline YAML/JSON `packText` (max 64 KB) in isolation and optionally tests a `sampleLine` (max 32 KB) with PII-sanitized preview output. Never mutates live pipeline state or writes to WORM. |
| `POST /api/decoders/packs/reload` | `settings:manage` | Triggers an immediate atomic snapshot reload from the configured directory. |

The Web Console (`DecodersView` -> **Decoder Packs** tab) displays the read-only inventory of loaded packs, snapshot status, and validation errors.

---

## 6. Security Review Notes

1. **ReDoS Posture (`regex` primitive):**
   - Every `regex` pack is compiled exclusively with `RegexOptions.NonBacktracking | RegexOptions.CultureInvariant` and an explicit match timeout (`100ms` default, capped at `250ms` max).
   - Patterns containing backreferences (`\1`, `\k<name>`), lookahead/lookbehind assertions (`(?=...)`, `(?<=...)`), atomic groups, or other constructs unsupported by the finite-automaton engine are rejected at load/validation time with `UNSAFE_REGEX`.
   - Patterns are capped at `1,024` characters and raw log inputs remain bounded by `LogDecoderPipeline.MaxRawLogLength` (`32 KB`).
   - Any `RegexMatchTimeoutException` fails closed (returns `false`) without throwing or blocking ingestion.

2. **Resource & Payload Size Caps:**
   - Single pack file / `packText`: `64 KB` (`65,536` UTF-8 bytes) and `1,000` lines max, enforced before reading from disk (with bounded stream reads to prevent TOCTOU growing-file OOM) and on `POST /api/decoders/packs/validate` (`[RequestSizeLimit(128 * 1024)]` + explicit byte checks).
   - Maximum `256` packs per directory; maximum `16` pre-match literals and `16` exclude literals per pack (each max `128` chars); maximum `64` mapped fields / delimited headers / extracted fields per line; values truncated at `2,048` chars.
   - `JSON` parsing enforces `MaxDepth = 16` for packs and `MaxDepth = 32` / `MaxFlattenDepth = 6` for log payloads.

3. **Path Traversal & Symlink Protection:**
   - Relative `Siem:DecoderPacks:Directory` values containing `..` traversal segments or escaping the application base directory are rejected with `PATH_TRAVERSAL` (fail closed).
   - NUL characters in paths are rejected.
   - Every enumerated subdirectory and file is canonicalized via `Path.GetFullPath` and verified to reside inside the resolved pack root.
   - Symbolic links and reparse points (both the root directory and any child directory or file) are rejected with `SYMLINK_REJECTED`.
   - API error responses report only relative filenames (`source`) and never expose host absolute paths.

4. **No Code Execution:**
   - Packs are strictly declarative data parsed by a zero-reflection YAML/JSON parser (`DecoderPackParser`) with an explicit allowlist of 5 built-in C# primitives.
   - No dynamic C# compilation, scripting engine, expression evaluator, reflection type instantiation, or external process invocation exists anywhere in the pack loader or runtime.
