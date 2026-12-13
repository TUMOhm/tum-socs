# Threat-Intelligence IOC Feed Matcher (`IMPLEMENTED`, off by default)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** `Tum.Siem.Infrastructure/ThreatIntel/` (`IocFeedService.cs`, `IocFeedParser.cs`, `IocSnapshot.cs`), `IIocMatcher.cs`, `IocOptions.cs`, `IocFeedsController.cs`, `EventIngestionPipeline.cs`
- **Tests:** `tests/Tum.Log.Tests/ThreatIntel/IocFeedTests.cs`, `IocPipelineAndApiTests.cs` (fixtures in `tests/Tum.Log.Tests/Fixtures/ThreatIntel/`)

Downloads indicator feeds (MISP, abuse.ch) into an in-memory store and raises an alert when an ingested event carries a known-bad IP, domain or file hash.

---

## 1. Behaviour

- **Hook point:** `EventIngestionPipeline` calls the matcher on every sealed event, before smart sampling (the same position as behavioral scoring), for single and batch ingest. The ledger write is unaffected: matching happens after the event is sealed.
- **Alert:** one alert per matched indicator, `StandardAction = THREAT_INTEL_IOC_MATCH`, severity `High`, risk `80`. The title and description carry the **feed name**, **indicator type** (`ip`, `domain`, `md5`, `sha1`, `sha256`), the **indicator value** and the event field that matched. The alert is dispatched in the tenant of the event. The indicators themselves are shared by all tenants (a feed is not tenant data).
- **Not a Sigma rule:** matches do not appear in `SigmaMatchesCount` or the dynamic risk score; they are separate alerts.
- **Event fields read:** `ClientIp`, `RequestPath` (host of an absolute URL), and the attributes `DestinationIp`, `SourceIp`, `src_ip`, `dst_ip`, `Hostname`, `DestinationHostname`, `QueryName`, `Domain`, `Url`, and for hashes `SHA256`, `SHA1`, `MD5`, `FileHash`, `Hash`, `Hashes` (a Sysmon-style `SHA1=..,MD5=..,SHA256=..` list is split). Names are case-insensitive. A decoder that writes other names needs a decoder mapping to one of these.
- **Matching rules:**
  - IPs are normalised with `IPAddress` (IPv6 canonical form, IPv4-mapped IPv6 becomes IPv4); shorthand such as `1` or values with a port or prefix are not addresses.
  - Domains are lowercased with the trailing dot stripped. An indicator `evil.com` matches `evil.com` and any subdomain (`a.b.evil.com`), never a look-alike (`notevil.com`) and never a bare top-level label.
  - Hashes are lowercase hex; the length decides the type (32 md5, 40 sha1, 64 sha256), any other length is rejected.
- **Store:** one immutable `IocSnapshot` per feed (frozen hash sets, O(1) lookup). A sync builds a new snapshot and swaps it in whole. No Bloom filter in front: exact sets are cheap until memory at multi-million indicators matters (see the `ponytail:` note in `IocSnapshot.cs`).
- **At most 8 matches are reported per event.**

## 2. Configuration

Everything is off by default: the feature (`Siem:Ioc:Enabled`) and each feed (`Enabled`) must both be `true`.

```json
{
  "Siem": {
    "Ioc": {
      "Enabled": true,
      "Feeds": [
        { "Name": "feodo",  "Format": "FeodoIpBlocklist", "Url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Enabled": true, "IntervalMinutes": 60 },
        { "Name": "urlhaus", "Format": "UrlhausHostfile", "Url": "https://urlhaus.abuse.ch/downloads/hostfile/", "Enabled": true, "IntervalMinutes": 60 },
        { "Name": "misp", "Format": "MispJson", "Url": "https://misp.example.org/attributes/restSearch", "Enabled": true, "IntervalMinutes": 30 }
      ]
    }
  }
}
```

| Field | Meaning |
| :--- | :--- |
| `Name` | Unique (case-insensitive), 1-64 characters; shown in alerts and the status endpoint. |
| `Format` | `MispJson`, `FeodoIpBlocklist`, `UrlhausHostfile`, `ThreatFoxCsv`, `MalwareBazaarSha256`. |
| `Url` | Absolute `http`/`https` URL. A feed with an invalid definition is skipped with a warning. |
| `Enabled` | Default `false`. |
| `IntervalMinutes` | Default `60`, clamped to 5 to 10080. The first sync runs at start-up. |
| `ApiKey` | MISP only; sent as the `Authorization` header, and only when `Url` is `https` (otherwise the sync fails with `lastError` and no request is sent; other formats never send it). Supply it from an environment variable or secret (`Siem__Ioc__Feeds__2__ApiKey`), never commit it. It is not logged, put in errors, or returned by the API. |

## 3. Feed formats

| Format | Source | Request | Indicators read |
| :--- | :--- | :--- | :--- |
| `MispJson` | MISP `/attributes/restSearch` | `POST` with `{"returnFormat":"json","to_ids":1}` | `ip-src`, `ip-dst`, `ip-src\|port`, `ip-dst\|port`, `domain`, `hostname`, `domain\|ip`, `md5`, `sha1`, `sha256`, `filename\|md5`, `filename\|sha1`, `filename\|sha256`. Other types (for example `url`) are counted as unsupported. |
| `FeodoIpBlocklist` | abuse.ch Feodo Tracker | `GET` | One IP per line; `#` comments. |
| `UrlhausHostfile` | abuse.ch URLhaus hostfile | `GET` | `127.0.0.1 <host>` lines (host or IP); `#` comments. |
| `ThreatFoxCsv` | abuse.ch ThreatFox export | `GET` | Quoted CSV; columns found from the `# "first_seen_utc", ..., "ioc_value", "ioc_type"` header comment (default columns 3 and 4). `ip:port` (port stripped), `domain`, `md5_hash`, `sha1_hash`, `sha256_hash`; `url` and others are unsupported. |
| `MalwareBazaarSha256` | abuse.ch MalwareBazaar | `GET` | One SHA256 per line; `#` comments. |

Parsers never throw. A malformed line or attribute is skipped and counted (logged per sync as `malformed`; valid records of an unused kind are `unsupported`). A body that is unusable as a whole (for example HTML where JSON was expected, or a body whose every record is malformed) is a sync failure; an empty export or one with only valid but unused records still succeeds.

## 4. Limits and failure semantics

- **Timeout:** 2 minutes for the whole download. **Size cap:** 64 MiB per response, enforced from `Content-Length` and again while streaming. Not configurable.
- **Failure:** a failed sync (HTTP error, timeout, oversize, unusable body) keeps the last good snapshot active, leaves `lastSyncUtc` at the last success and records `lastError`. The next successful sync clears the error.
- **Restart:** the store is memory only; indicators are reloaded by the start-up sync. Until it completes (or if the feed is unreachable on a fresh start) nothing matches.
- **Outbound requests** use the shared SSRF-protected handler (no redirects, no proxy, metadata/link-local addresses blocked). Private-network MISP servers are reachable.
- **Not covered:** no per-tenant indicator sets, no UI, no persistence of matches beyond the alert, no URL-path or full-URL indicators, no CIDR ranges.

## 5. Status endpoint

`GET /api/threat-intel/ioc/feeds` returns, per configured feed:

```json
[{ "name": "feodo", "enabled": true,
   "indicatorCounts": { "ip": 412, "domain": 0, "md5": 0, "sha1": 0, "sha256": 0 },
   "lastSyncUtc": "2026-12-13T08:00:00+00:00", "lastError": null }]
```

Requires the `Admin` role and the `settings:read` policy, and the platform tenant (a tenant administrator receives `403`). Unauthenticated callers receive `401`. `enabled` is `false` for every feed while the feature is off.
