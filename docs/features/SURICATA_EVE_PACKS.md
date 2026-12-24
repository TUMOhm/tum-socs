# Suricata EVE JSON Decoder Packs (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`decoder-packs/ids/`](../../decoder-packs/ids/), [`DECLARATIVE_DECODER_PACKS.md`](DECLARATIVE_DECODER_PACKS.md)
- **Verification Evidence:** [`SuricataEvePackTests.cs`](../../tests/Tum.Log.Tests/SuricataEvePackTests.cs), [`suricata-eve-json.jsonl`](../../tests/Tum.Log.Tests/Fixtures/DecoderPacks/suricata-eve-json.jsonl)

---

## 1. Scope

TUM-SOCS **ingests Suricata output; it does not inspect packets.** Suricata (or any EVE-compatible sensor) does the packet capture, protocol parsing and rule matching. The platform reads the `eve.json` records it writes. No deep packet inspection, TLS decryption or payload capture exists in this feature, and none is planned for it.

Eleven built-in [declarative decoder packs](DECLARATIVE_DECODER_PACKS.md) in `decoder-packs/ids/` decode the EVE `event_type` values `alert`, `dns`, `http`, `tls` and `flow`. Other event types (`stats`, `fileinfo`, `smb`, `ssh`, and so on) are not decoded by these packs.

Ship the file to the platform like any other log: tail `eve.json` with the endpoint agent's log tailer, or forward it over syslog. One JSON object per line is required (the Suricata default).

## 2. Field mapping

| EVE field | Normalised field |
| :--- | :--- |
| `timestamp` | event time (UTC; the `+0700` style offset Suricata writes is accepted) |
| `src_ip`, `src_port` | `client_ip`, `source_port` |
| `dest_ip`, `dest_port` | `destination_ip`, `destination_port` |
| `proto`, `app_proto` | `protocol`, `application_name` |
| `host` | `hostname` (the sensor, when `sensor-name` is set) |
| `alert.signature` | `message`, attribute `rule_name` |
| `alert.signature_id`, `alert.category`, `alert.severity` | attributes `signature_id`, `alert_category`, `alert_severity` |
| `alert.action` | `action` (`allowed` or `blocked`) |
| `community_id`, `flow_id`, `in_iface` | attributes `community_id`, `flow_id`, `in_interface` |
| `dns.rrname`, `dns.rrtype`, `dns.rcode`, first answer | attributes `dns_query`, `dns_type`, `dns_rcode`, `dns_answer` |
| `http.http_method`, `http.url`, `http.status` | `http_method`, `request_path`, `status_code` |
| `http.hostname`, `http.http_user_agent` | attributes `http_host`, `user_agent` |
| `tls.sni`, `tls.version`, `tls.subject`, `tls.issuerdn` | attributes `tls_sni`, `tls_version`, `tls_subject`, `tls_issuer` |
| `tls.ja3.hash`, `tls.ja3s.hash`, `tls.ja4` | attributes `ja3`, `ja3s`, `ja4` |
| `flow.bytes_toserver`, `flow.bytes_toclient` | attributes `bytes_sent`, `BytesReceived` |
| `flow.pkts_toserver`, `flow.pkts_toclient`, `flow.state`, `flow.reason`, `flow.age` | attributes `packets_sent`, `packets_received`, `flow_state`, `flow_reason`, `flow_age` |

`community_id` appears only when `community-id: yes` is set in the Suricata `eve-log` section. The logsource is `suricata` / `eve` with category `ids` (alerts), `dns`, `http`, `tls` or `network_connection` (flow).

## 3. Curated defaults against alert fatigue

The pack format maps a field to a value but has no value translation and no drop action. Two things follow.

**Levels are chosen by routing, not by mapping.** A numeric `alert.severity` of 1 would be read by the shared normaliser as `Information`, which is the opposite of Suricata's meaning (1 is the most severe). So `alert.severity` is not mapped to the event level. Instead seven alert packs match on the raw text and each sets a fixed level:

| Pack (priority) | Matches | Event level | Category |
| :--- | :--- | :--- | :--- |
| `suricata-eve-alert-info-not-suspicious`, `suricata-eve-alert-info-protocol-decode`, `suricata-eve-alert-info-unknown`, `suricata-eve-alert-info-misc` (28) | one pack per informational `category`: `Not Suspicious Traffic`, `Generic Protocol Command Decode`, `Unknown Traffic`, `Misc activity`, whatever the severity | `Information` | `AuditTrail` |
| `suricata-eve-alert-high` (29) | `alert.severity` 1 | `Error` | `SecurityThreat` |
| `suricata-eve-alert-low` (30) | `alert.severity` 3 | `Information` | `SecurityThreat` |
| `suricata-eve-alert` (31) | any other alert: severity 2, 4 or more, or none | `Warning` | `SecurityThreat` |

**Upgrading an override:** the four `suricata-eve-alert-info-*` packs replace the single pack `suricata-eve-alert-informational`. A user pack saved under the old id is no longer an override: it loads as a separate pack, and at priority 28 the new packs are tried first, so its custom level or mappings stop applying. Copy the customisation to the new ids you need, then delete the old pack. Decoder Studio stores at most 128 local packs, so check first that there are enough free slots for the new ones. Each save takes effect on its own: if the old pack has to go first to make room, its categories use the built-in defaults until the new packs are saved.

The numeric severity is always kept in the `alert_severity` attribute. `dns`, `http`, `tls` and `flow` records are `Information` / `AuditTrail`.

**Known limits of this routing:**

- Matching is on the compact JSON Suricata writes (`"event_type":"alert"`, no spaces). A re-serialised line with spaces after the colons is not routed to these packs.
- The severity match is by text prefix, so a custom rule priority of 10 to 19 is treated as 1, and 30 to 39 as 3. Default Suricata rules use 1 to 3.
- The informational match relies on Suricata writing `category` immediately before `severity` in the alert object.
- A pack only recognises records by their `event_type` text. Another JSON producer that emits the same compact `"event_type":"dns"` text would also be routed to a pack.

**Dropping noise is not expressible in a pack.** Reduce volume at the sensor instead:

```yaml
# suricata.yaml: write only the event types the packs decode
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      community-id: yes
      types:
        - alert
        - dns
        - http
        - tls
        - flow
```

```text
# threshold.config: cap a noisy rule, or silence a source you have reviewed
threshold gen_id 1, sig_id 2210045, type limit, track by_src, count 1, seconds 300
suppress gen_id 1, sig_id 2027863, track by_src, ip 192.0.2.0/24
```

Raise or lower a rule's `priority` in your own rule files (or `classification.config`) to move it between the severity packs. Keep `flow` and `http` types off if you only want detections: they are the highest-volume record types.

## 4. Sensor placement (SPAN / TAP)

Suricata sees only the traffic delivered to its capture interface, so placement decides coverage.

- **TAP** (passive network tap): a full, unmodified copy of the link and no load on the switch. Prefer it for uplinks you must not miss.
- **SPAN / mirror port**: cheap and flexible, but the switch may drop mirrored frames under load, and one mirrored port that carries both directions of a busy link can exceed the mirror port's capacity. Mirror the uplink or the server VLANs, not every access port.
- Place the sensor where both directions of a flow pass (an asymmetric path produces partial flows and missed rules), and decide whether it sits inside or outside NAT: behind the firewall the internal addresses are visible, in front of it they are not.
- Use a dedicated capture NIC with no IP address, and keep management traffic (the log shipping path) on a separate interface.
- Check drops with Suricata's own `stats` counters (`capture.kernel_drops`); a sensor that drops packets is silently blind. The `stats` event type is not decoded by these packs; monitor it on the sensor.

## 5. TLS 1.3 visibility limits

These limits come from the protocol and from what Suricata can see on the wire, not from this platform:

- **No payload inspection.** Encrypted application data is not decrypted. Rules on HTTP content, file names or DNS-over-HTTPS queries do not fire on TLS 1.3 traffic, and `http` records exist only for cleartext HTTP.
- **Handshake metadata only.** The `tls` record carries what is visible in the handshake: SNI, version, and the certificate subject and issuer when the certificate is sent in the clear. In TLS 1.3 the server certificate is encrypted, so `tls_subject` and `tls_issuer` are usually absent.
- **SNI can be hidden.** With Encrypted Client Hello (ECH) the real server name is encrypted and `tls_sni` is empty or shows only a shared front name. Do not treat a missing SNI as benign.
- **JA3, JA3S and JA4 are metadata.** They fingerprint the client and server handshake. They help to cluster and to hunt, but they are not proof of a specific application or of malice, and clients can change them. They are stored as attributes (`ja3`, `ja3s`, `ja4`), not as verdicts.
- **Flows still show shape.** Even when content is hidden, `flow` records give addresses, ports, byte and packet counts and duration.

## 6. Verification and limits

- `SuricataEvePackTests` decode a synthetic fixture covering every event type (documentation addresses `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and assert the mapped fields and levels, plus non-EVE JSON, a missing `event_type`, truncated lines and boundary severities.
- The fixture is hand-written from the documented EVE layout. **No pack has been run against output captured from a real Suricata sensor**; field names can differ between Suricata versions (for example the DNS `answers` layout). Validate against your own `eve.json` before relying on the packs.
