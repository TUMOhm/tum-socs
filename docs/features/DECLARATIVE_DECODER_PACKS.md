# Declarative YAML / JSON Decoder Packs (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`DecoderPackModels.cs`](../../Tum.Log/Core/Models/Decoders/DecoderPackModels.cs), [`DecoderPackParser.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackParser.cs), [`DecoderPackPrimitives.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackPrimitives.cs), [`CompiledDecoderPack.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/CompiledDecoderPack.cs), [`AhoCorasickRouter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/AhoCorasickRouter.cs), [`DecoderPackStore.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackStore.cs), [`LogDecoderPipeline.cs`](../../Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs), [`DecodersController.cs`](../../Tum.Siem.Server/Controllers/DecodersController.cs), [`DecoderStudioController.cs`](../../Tum.Siem.Server/Controllers/DecoderStudioController.cs), [`DecoderStudioService.cs`](../../Tum.Siem.Infrastructure/Ingestion/DecoderStudioService.cs), [`DecoderSampleAnalyzer.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderSampleAnalyzer.cs), [`DecoderPackYamlWriter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackYamlWriter.cs), [`DecoderStudioView.tsx`](../../Tum.Siem.Web/src/components/decoders/DecoderStudioView.tsx)
- **Verification Evidence:** [`DeclarativeDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/DeclarativeDecoderPacksTests.cs), [`SeaDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksTests.cs), [`DecoderStudioTests.cs`](../../tests/Tum.Log.Tests/DecoderStudioTests.cs), [`DecoderStudioApiTests.cs`](../../tests/Tum.Log.Tests/DecoderStudioApiTests.cs), [`decoderStudioState.test.ts`](../../tests/Tum.Siem.Web.Unit/decoderStudioState.test.ts)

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
| `timezone` | No | `string` | Fixed UTC offset of the sender's clock, applied to zone-less BSD syslog header times such as `Apr 15 10:15:20`: `UTC`, `GMT`, `Z` or an offset from `-14:00` to `+14:00` (`+07:00`, `+0700`, `+07`). Default UTC, so packs without it behave as before. The offset applies only where the pack sees the raw line: lines the syslog decoder does not decode, or a pack that sets its own timestamp from the message. A `<PRI>`-prefixed RFC 3164 header that the syslog decoder has already parsed stays UTC, because the pack then receives only the message. Anything else, including IANA names such as `Asia/Bangkok`, fails the pack with `INVALID_TIMEZONE`. It is a fixed offset, so it is exact only for a zone without daylight saving; for a zone that observes it, the offset is wrong for part of the year. Timestamps that carry their own offset or are epoch values are not changed. |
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
| `delimited` | `headers` (required, `1..64` unique column names), `delimiter` (default `,`; use `"\t"` for TSV), `quote` (default `"`), `trim_fields` (default `true`), `min_columns` (default `min(2, headers.Count)`), `strict_columns` (default `false`), `expect_column` + `expect_value` (optional; the parsed column must equal the value, case-insensitive) | Span-based RFC 4180 CSV/TSV parser supporting quoted fields and `""` escapes. Fails closed on unclosed quotes or malformed quoting. |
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
      "Directory": "decoder-packs",
      "EnableHotReload": true,
      "ReloadDebounceMs": 300
    }
  }
}
```

`Directory` defaults to `decoder-packs`, resolved against the application directory (see [Built-In Vendor Packs](#6-built-in-vendor-packs)).

### REST Endpoints (`DecodersController`)

| Method & Route | RBAC Policy | Description |
| :--- | :--- | :--- |
| `GET /api/decoders/packs` | `decoders:read` | Returns loaded pack summaries, snapshot generation, directory status, and any validation errors (relative filenames only). |
| `POST /api/decoders/packs/validate` | `settings:manage` | Validates inline YAML/JSON `packText` (max 64 KB) in isolation and optionally tests a `sampleLine` (max 32 KB) with PII-sanitized preview output. Never mutates live pipeline state or writes to WORM. |
| `POST /api/decoders/packs/reload` | `settings:manage` | Triggers an immediate atomic snapshot reload from the configured directory. Answers `409` while a Decoder Studio change awaits its audit entry (the reload attempt is deferred behind that change and may not take effect if the change rolls back, so a `409` is not a promise of activation; check the inventory) and `503` after a failed Studio rollback has blocked reloads; the previous inventory is never returned as a completed reload. |

The Web Console (`DecodersView` -> **Decoder Packs** tab) displays the read-only inventory of loaded packs, snapshot status, and validation errors. Packs are authored in the [Decoder Studio](#8-decoder-studio-single-node).

---

## 6. Built-In Vendor Packs

33 packs ship in [`decoder-packs/`](../../decoder-packs/) and load by default. They are copied next to the server binaries at build and publish time and into the container image.

- **Override:** set `Siem:DecoderPacks:Directory` to your own directory. It replaces the built-in set, so copy over any built-in packs you still want.
- **Disable:** set it to an empty string.
- **Evidence:** every pack is tested against hand-written, sanitized samples in [`tests/Tum.Log.Tests/Fixtures/DecoderPacks/`](../../tests/Tum.Log.Tests/Fixtures/DecoderPacks/) by [`SeaDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksTests.cs) and the regression tests in [`SeaDecoderPacksReviewTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksReviewTests.cs) and [`DecoderPacksFollowUpTests.cs`](../../tests/Tum.Log.Tests/DecoderPacksFollowUpTests.cs). All samples are synthetic, written from the formats the packs target.
- **Known limit, no validation on real devices:** no pack has been run against output captured from a vendor device, appliance firmware or cloud tenant, and none has been checked against the vendor's own documentation or the SigmaHQ corpus. Field names, message layouts and severity scales may differ from the samples. Validate each pack against your own logs before relying on it.
- **`logsource` values** follow SigmaHQ naming where a convention exists. They have not been validated against the SigmaHQ rule corpus.

| Pack id | Primitive | `product` / `service` / `category` | Normalized targets | `TumLogEntry.Attributes` |
| :--- | :--- | :--- | :--- | :--- |
| `fortigate-syslog` | `kv` | `fortigate` / `fortios` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `timestamp`, `event_name`, `message` | `rule_name`, `policy_id`, `log_id`, `fortigate_type`, `fortigate_subtype`, `vdom`, `dev_id`, `in_interface`, `out_interface`, `BytesReceived`, `bytes_sent`, `reason` |
| `paloalto-panos-traffic` | `delimited` | `paloalto` / `traffic` / `firewall` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action` | `rule_name`, `serial_number`, `subtype`, `from_zone`, `to_zone`, `in_interface`, `out_interface`, `session_end_reason`, `BytesReceived`, `bytes_sent` |
| `paloalto-panos-threat` | `delimited` | `paloalto` / `threat` / `firewall` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `threat_id`, `subtype`, `from_zone`, `to_zone`, `direction`, `serial_number`, `url_category` |
| `paloalto-panos-system` | `delimited` | `paloalto` / `system` / `firewall` | `timestamp`, `hostname`, `application_name`, `severity`, `event_name`, `message` | `event_id`, `subtype`, `module`, `object_name`, `serial_number` |
| `sophos-firewall-kv` | `kv` | `sophos` / `xg` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `rule_id`, `log_id`, `log_type`, `log_component`, `log_subtype`, `device_model`, `in_interface`, `out_interface`, `BytesReceived`, `bytes_sent` |
| `mikrotik-routeros-firewall` | `regex` | `mikrotik` / `firewall` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `severity` | `rule_name`, `chain`, `in_interface`, `out_interface`, `packet_len` |
| `mikrotik-routeros-dhcp` | `regex` | `mikrotik` / `dhcp` / `dhcp` | `hostname`, `client_ip`, `severity`, `action`, `application_name`, `event_name` | `dhcp_server`, `client_mac`, `client_hostname` |
| `mikrotik-routeros-auth` | `regex` | `mikrotik` / `system` / `authentication` | `hostname`, `user_id`, `client_ip`, `destination_ip`, `protocol`, `action`, `severity`, `event_name` | `topic` |
| `m365-entra-signinlogs` | `json` | `azure` / `signinlogs` / `authentication` | `timestamp`, `client_ip`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `tenant_id`, `error_code`, `client_app`, `risk_level`, `conditional_access`, `rule_name`, `correlation_id` |
| `m365-entra-auditlogs` | `json` | `azure` / `auditlogs` / `audit` | `timestamp`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `tenant_id`, `target_user`, `target_resource`, `target_type`, `audit_category`, `correlation_id` |
| `m365-defender-alerts` | `json` | `m365` / `threat_detection` / `antimalware` | `timestamp`, `hostname`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `alert_id`, `incident_id`, `mitre_technique`, `rule_name`, `threat_category`, `tenant_id` |
| `cisco-asa-connection` | `regex` | `cisco` / `asa` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action`, `event_name` | `cisco_message_id`, `cisco_severity`, `connection_id`, `direction`, `in_interface`, `out_interface`, `duration`, `BytesReceived` |
| `cisco-asa-deny` | `regex` | `cisco` / `asa` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `cisco_message_id`, `cisco_severity`, `rule_name`, `in_interface`, `out_interface` |
| `cisco-asa-auth` | `regex` | `cisco` / `asa` / `authentication` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `protocol`, `user_id`, `action` | `cisco_message_id`, `cisco_severity`, `vpn_group`, `in_interface`, `duration`, `bytes_sent`, `BytesReceived`, `reason` |
| `checkpoint-syslog-kv` | `kv` | `checkpoint` / `firewall` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `rule_uid`, `product`, `in_interface`, `in_zone`, `out_zone`, `log_uid` |
| `checkpoint-syslog-native` | `kv` | `checkpoint` / `firewall` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `rule_uid`, `product`, `in_interface`, `in_zone`, `out_zone`, `log_uid` |
| `checkpoint-cef` | `cef_leef` | `checkpoint` / `firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `rule_uid`, `in_zone`, `out_zone`, `cef_product`, `cef_signature_id` |
| `huawei-usg-syslog` | `kv` | `huawei` / `usg` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `vsys`, `src_zone`, `dst_zone`, `attack_name`, `syslog_id` |
| `crowdstrike-falcon-json` | `json` | `crowdstrike` / `falcon` / `edr` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `detect_id`, `sensor_id`, `rule_name`, `mitre_tactic`, `mitre_technique`, `command_line`, `file_path`, `sha256`, `process_id`, `parent_process_id`, `event_type`, `severity_value` |
| `sentinelone-cef` | `cef_leef` | `sentinelone` / `mgmt` / `edr` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `file_name`, `sha256`, `classification`, `confidence`, `cef_product` |
| `sentinelone-json` | `json` | `sentinelone` / `threats` / `edr` | `timestamp`, `hostname`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `threat_id`, `rule_name`, `classification`, `confidence`, `mitigation_status`, `file_path`, `sha256`, `agent_uuid`, `site_name` |
| `sangfor-ngaf-syslog` | `kv` | `sangfor` / `ngaf` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `rule_id`, `log_type`, `src_zone`, `dst_zone`, `attack_type` |
| `suricata-eve-alert-info-not-suspicious`, `suricata-eve-alert-info-protocol-decode`, `suricata-eve-alert-info-unknown`, `suricata-eve-alert-info-misc`, `suricata-eve-alert-high`, `suricata-eve-alert-low`, `suricata-eve-alert`, `suricata-eve-dns`, `suricata-eve-http`, `suricata-eve-tls`, `suricata-eve-flow` | `json` | `suricata` / `eve` / `ids`, `dns`, `http`, `tls`, `network_connection` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `application_name`, `action`, `severity`, `event_name`, `message`, `http_method`, `request_path`, `status_code` | `rule_name`, `signature_id`, `alert_category`, `alert_severity`, `community_id`, `flow_id`, `dns_query`, `http_host`, `tls_sni`, `tls_version`, `ja3`, `ja3s`, `ja4`, `bytes_sent`, `BytesReceived`, `packets_sent`, `packets_received` (see [SURICATA_EVE_PACKS.md](SURICATA_EVE_PACKS.md)) |

A target or attribute is filled only when the source line carries it, with one exception: `severity` is always set. When the line carries none, it is the pack's declared default `severity` if there is one, otherwise `Information`, so an `Information` result does not prove the source line said so. Unmapped keys are kept in the decoded fields.

### Known Limits

- **FortiGate:** `protocol` is the `service` name (for example `HTTPS`) when present, otherwise the `proto` number.
- **Palo Alto PAN-OS:** column positions follow the default syslog CSV layout; custom log formats are not handled. `system` records carry no IP or user columns.
- **Sophos:** keyed on `device_name` and `log_component`. The event time is `timestamp` when present, otherwise `date`, `time` and `timezone` joined; a `timezone` that is not UTC/GMT/Z or a numeric offset (for example a zone abbreviation) leaves the time unset, so ingestion time is used.
- **MikroTik:** firewall lines state no verdict, so `action` is not set; the log prefix is in `rule_name`. The firewall, DHCP and login packs read the syslog header time; the header has no year or zone, so it is taken as UTC in the current year unless the pack sets `timezone` (the built-in packs do not; copy a pack into your own directory to set it). VPN login lines put the tunnel type (`l2tp`, `pptp`, `ovpn`, `sstp`) in `protocol`. DHCP `deassigned ... from <mac>` and `offering lease ... without success` lines are decoded; the latter has no client hostname.
- **Entra ID:** diagnostic export records with a `category` of `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` or `AuditLogs`; Microsoft Graph API objects without it are not matched. Routing looks for the `"category":"..."` text (with or without a space after the colon) in the raw record, not at the parsed JSON, so a record that writes the property in another form, for example with a space before the colon, is not matched; a Defender alert that only mentions one of these words in a title or description stays on the Defender pack. The sign-in `action` is the result code (`0` is success); Conditional Access status is in `conditional_access`.
- **Cisco ASA/FTD:** only message ids 302013-302016, 106001, 106006, 106007, 106015, 106023, 106100, 113004, 113005, 113019, 605004 and 605005. Teardown messages state no direction, so source and destination keep the order logged. That order can be the reverse of the matching `Built` message: for an outbound connection the `Built` line lists the inside initiator first, the teardown line lists the outside endpoint first (see the sample fixtures), so `client_ip` and `destination_ip` of a teardown event are not the client and server of the connection. Join on `connection_id` and take the endpoints from the `Built` event. Message 106007 is decoded with its `due to DNS Response` / `due to DNS Query` suffix; 605004 and 605005 are decoded for `from serial to console` logins, which carry only the user and action.
- **CrowdStrike Falcon:** `severity` comes from `SeverityName` only. The numeric `Severity` is not mapped because its scale is not the shared 1-10 one (the sample detection event uses a 1-5 style value, and CrowdStrike is reported to use 0-100 for `EppDetectionSummaryEvent`, which this repository has not verified), so that mapping would misclassify it; the number is kept in `severity_value` and a record without `SeverityName` reports `Information`.
- **Check Point Log Exporter:** the native `[key:"value"; ...]` layout has not been verified against Check Point's own documentation, and its samples are synthetic; treat it as unverified. The RFC 5424 envelope ends the structured-data element at the first `]` that is not backslash-escaped (`\]`, `\"`, `\\`) and not inside a quoted value, so `]` inside a value no longer cuts the record short; a stray unbalanced `"` inside the element drops `structured_data` but keeps the envelope fields, with everything from the opening `[` onwards as the message. The message may span several lines in both cases.
- **Check Point, SentinelOne:** CEF, key-value (`key=value`, the Generic export) and for Check Point the native Log Exporter syslog layout (`[key:"value"; ...]`, pack `checkpoint-syslog-native`) or JSON forms only; LEEF is not covered.
- **Suricata EVE:** the level of an alert comes from which pack matches its raw text, not from a field mapping, because the numeric `alert.severity` has no value translation in the pack format. See [SURICATA_EVE_PACKS.md](SURICATA_EVE_PACKS.md) for the routing rules and limits.
- **Huawei USG, Sangfor NGAF:** formats vary between firmware releases; the packs cover the key-value layouts shown in the samples.

### Engine Behaviour the Packs Rely On

- `kv` skips a leading syslog `<PRI>` of one to three digits.
- Epoch timestamps may be in seconds, milliseconds or nanoseconds.
- A `timestamp` mapping source written `date+time` or `date+time+timezone` joins those fields; the timezone must be UTC/GMT/Z or a numeric offset from `-14:00` to `+14:00` (`+07`, `+0700`, `+07:00`), otherwise that source is skipped, as is a result outside the supported date range. A field literally named like the source (for example `event+time`) is used as the timestamp itself and wins over joining. In `json` packs the component fields are extracted ahead of the field budget; components nested under arrays are not available.
- `delimited` accepts `expect_column` with `expect_value`: the parsed column must equal the value (case-insensitive) or the pack does not match, so a literal in a free-text column cannot pull a record of another type into the pack. The PAN-OS packs check `log_type`.
- A numeric segment in a `json` source path selects an array element, for the first 64 elements (`evidence.0.hostName`).
- The shared severity and action normalizers also recognise `emergency`, `malicious`, `suspicious`, `accept`, `permitted`, `reject`, `reset-*`, `prevent` and `kill` forms, so built-in C# decoders classify these words the same way.

---

## 7. Security Review Notes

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

---

## 8. Decoder Studio (Single Node)

The Decoder Studio is an administrator-only authoring surface for decoder packs on **one node**. An administrator pastes one sample log line, the studio detects its structure, the administrator clicks tokens to map them to normalized fields, and the studio previews the normalized event together with the Sigma rules the pack would feed. Saved packs are local to the node.

**Out of scope by design:** fleet push, drift control, approval workflows, and per-tenant or multi-node distribution. Packs live in a local directory on the node that saved them and are never copied elsewhere.

### 8.1 Storage and Override Semantics

- Studio packs are stored as YAML files in `Siem:DecoderPacks:UserDirectory`. When unset, the directory is `decoder-packs-user` inside `Siem:StorageDirectory`.
- `DecoderPackStore` loads the built-in directory first and then the user directory with the same reader, parser, size caps, and symlink and traversal guards as built-in packs. A user pack whose `id` equals a built-in pack **replaces** that pack in the active snapshot (an override). The built-in files are never written or deleted, and `BuiltInPacks` keeps the original for cloning and for restoring after the override is deleted.
- Studio saves go through the same `DecoderPackParser` and `CompiledDecoderPack.TryCompile` path as file-loaded packs. Regexes are compiled with `RegexOptions.NonBacktracking` and a bounded timeout, or the pack is rejected (`UNSAFE_REGEX` and related codes). There is no second parser or validator.
- A structured draft (`DecoderStudioDraft`) is converted to canonical YAML by `DecoderPackYamlWriter`, which single-quotes every scalar so operator text cannot inject YAML structure. The writer output is re-parsed and must re-serialize identically, or the save is rejected. JSON imports are stored as the same canonical YAML.
- Pack ids are the stored file names: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no `..`, no trailing dot, no Windows reserved device names. Routes never use the id as a path; the store looks it up in the loaded snapshot.
- At most 128 local packs (overrides included). Each save is one file, written through a temporary file and an atomic move; symbolic links are refused.
- A user directory that equals, contains, or lies inside the built-in directory (compared after resolving to absolute paths and following symbolic links and junctions; if a link cannot be resolved the overlap cannot be ruled out, so the user directory is disabled; bind mounts are not detected) disables studio writes and is reported as `DIRECTORY_OVERLAP`. A new pack never overwrites an existing file that holds a different pack id, and a replacement is refused (`409`) when the stored file no longer holds the requested id.

### 8.2 REST Endpoints (`DecoderStudioController`)

Every endpoint requires `settings:manage` and the platform tenant (packs are shared by all tenants on the node), and request bodies are capped at 512 KB. Pack text is capped at 64 KB and a sample at 32,768 characters on a single line.

| Method & Route | Description | Audit event |
| :--- | :--- | :--- |
| `POST /api/decoders/studio/analyze` | Tries each primitive on the sample (`kv` with several delimiters, `cef_leef`, `json`, `delimited` with generated `col_N` headers; `regex` is offered as manual authoring) and returns the extracted tokens (PII-sanitized, 200 characters per value) and a recommendation. | none (read-only) |
| `POST /api/decoders/studio/preview` | Validates a draft (YAML/JSON text or structured draft) with the sample and returns the shared PII-sanitized decode result, the canonical logsource, a count-only Sigma bucket summary, and missing-field hints. | none (read-only) |
| `GET /api/decoders/studio/packs` | Built-in packs and local packs with `origin` (`builtin`, `user`, `override`), plus local pack load errors. | none |
| `GET /api/decoders/studio/packs/{id}` | Structured draft and YAML of a pack. `?origin=builtin` returns the original text of an overridden built-in pack. | none |
| `GET /api/decoders/studio/packs/{id}/export` | The pack as a YAML file. | none |
| `POST /api/decoders/studio/packs` | Creates a local pack. An id that belongs to a built-in pack needs `overrideBuiltIn: true`. | `DECODER.STUDIO.PACK_CREATED` or `DECODER.STUDIO.PACK_OVERRIDDEN` |
| `PUT /api/decoders/studio/packs/{id}` | Replaces an existing local pack (the body id must match). | `DECODER.STUDIO.PACK_UPDATED` |
| `POST /api/decoders/studio/packs/{id}/override` | Copies a built-in pack verbatim into the local store as an override. | `DECODER.STUDIO.PACK_OVERRIDDEN` |
| `POST /api/decoders/studio/import` | Imports YAML/JSON pack text; an existing local id needs `replaceExisting: true`. | `DECODER.STUDIO.PACK_IMPORTED` |
| `DELETE /api/decoders/studio/packs/{id}` | Deletes a local pack. Deleting an override restores the built-in pack; built-in packs cannot be deleted (`409`). | `DECODER.STUDIO.PACK_DELETED` |

Conflicts return `409`, unknown ids `404`, validation failures `400` with the machine-readable validation errors, and a storage or audit failure `503`.

### 8.3 Audit and Fail-Closed Behavior

Every mutation appends a WORM entry (event name above, the acting user, pack id, version, primitive, logsource, and a SHA-256 prefix of the stored file). The file change is written first and the audit entry second; if the audit append fails, or no ledger is configured, the previous file state is restored, the snapshot is not reloaded, and the request returns `503`. A request cancelled before the ledger accepts the entry is rolled back the same way. While a mutation is waiting for the ledger, any other reload (the reload endpoint or the file watcher) is deferred until the mutation finishes, so an unaudited file is never published. If the rollback itself fails, the store blocks all further reloads (the active snapshot stays as it was), further studio mutations are refused with `503` and a recovery-required message, and an operator must restore the user pack directory and restart the service. After a successful audit the store reloads atomically, so the pack is live on ingestion immediately.

### 8.4 Sample Handling

The sample exists only in the request and in browser memory. It is never written to disk, the WORM ledger, the web audit record (which stores only the route), or an application log, and previews do not persist anything. `DecoderStudioTests.Sample_NeverReachesDiskLedgerOrLogs` and `DecoderStudioApiTests` assert this with a unique marker.

### 8.5 Preview, Bucket Summary and Missing-Field Hints

The preview decodes the sample with the draft pack, builds the same `TumLogEntry` the pipeline would build, and asks `SigmaExplainTracer.SummarizeBucketFieldRequirements` which Sigma logsource bucket the event lands in. That method uses the same logsource index, alias resolution, present-field mask and required-field mask as the Test & Explain trace, but never evaluates rule conditions and returns **counts only** (no rule ids or content). Global-bucket rules are counted but excluded from field requirements, because they apply to every event. A hint is raised for each bitmask-tracked event field that enabled scoped rules require and the draft does not produce, with the pack mapping target that can supply it (for example `user_id` or `attributes.Image`). Only the 18 bitmask-tracked fields are checked; a rule that needs another field is not reported.

### 8.6 Web Console

`DecoderStudioView` (route `/decoder-studio`, navigation entry shown only with `settings:manage`) walks through paste, detect, click-to-map (12 core normalized targets, 5 more, custom attributes, and the logsource product/service/category taken from a token value), pack details, live preview, then save, export, import, clone and override. Mapping helpers are covered by `decoderStudioState.test.ts`. The view itself is covered by type checks and lint but **has not been exercised by an automated browser test**.

### 8.7 Known Limits

- Match literals are never pre-filled from sample values: only structural markers (`CEF:`/`LEEF:`, the first key name of a `kv` or `json` sample) are suggested, so delimited and regex packs start without a literal and the administrator supplies a stable one.
- For `regex` packs the mapping step offers the named groups found in the pattern text (`(?<name>...)`); no sample value is involved.
- Analyzing a sample while editing a loaded pack keeps that pack's parser and mappings; choosing a detected format explicitly replaces the parser and drops mappings the new parser cannot produce.

- Sample analysis tries a fixed set of option combinations; it does not infer `regex` patterns, `expect_column` values, or composite timestamps.
- `delimited` candidates get generated `col_N` headers; rename columns in the pack text if you need named columns.
- Hints cover the 18 bitmask-tracked fields only, and the bucket summary reflects the rules loaded on the node at preview time.
- Local packs are not shared with other nodes. After restoring a node from backup, restore `decoder-packs-user` with it.
