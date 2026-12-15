# WORM Cold Archive & Disaster-Recovery Drill Runbook (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [ADR-002](../architecture/ADRs/ADR-002-worm-and-columnar-projection.md) · [DATA_RETENTION.md](DATA_RETENTION.md)
- **Code References:** `Tum.Log/Infrastructure/WormColdArchiver.cs`, `Tum.Log/Infrastructure/S3WormArchiveTarget.cs`, `Tum.Log/Infrastructure/S3WormArchiveOptions.cs`, `Tum.Log/Infrastructure/DirectoryDurability.cs`, `Tum.Log/Infrastructure/WormDrDrillRunner.cs`, `Tum.Log/Infrastructure/WormRetentionPurger.cs`, `Tum.Siem.Infrastructure/Audit/WormArchiveService.cs`, `Tum.Siem.Infrastructure/Audit/WormArchiveBackgroundService.cs`, `Tum.Siem.Server/Controllers/WormArchiveController.cs`, `Tum.Siem.Server/Cli/LedgerCommand.cs`
- **Verification:** `tests/Tum.Log.Tests/WormArchiveAndDrDrillTests.cs`, `tests/Tum.Log.Tests/S3WormArchiveTargetTests.cs`

---

## 1. Operational Semantics & Guarantees

TUM-OpenSIEM writes live immutable audit records into Gregorian UTC daily WORM ledger segments (`tumlog_yyyyMMdd.jsonl`, ordered via `LedgerFileOrder`). Cold archiving and disaster-recovery verification follow strict fail-closed invariants:

1. **Copy-Only Archiving:** Archiving **never** moves, rewrites, or deletes live ledger segments. Only completed, sealed prior-day segments (`segmentDateUtc < todayUtc` and age `>= ArchiveAfterDays`, with valid `.checkpoint.json` sidecars) are copied into an archive bundle. Today's active segment is never archived.
2. **Cryptographic Integrity Before Copy:** Every candidate segment is verified against the SHA-256 (v1/v2) or HMAC-SHA256 (v3) entry hash, previous-entry chain link, and rolling Merkle root before copying. Corrupt segments fail closed and abort the archive run.
3. **Atomic Bundle & Manifest Publishing:** Each archive bundle is staged in a hidden `.staging-*` directory using durable temp-file writes (`Flush(flushToDisk: true)`), verified against the computed SHA-256 digest, and moved atomically into `<ArchiveDirectory>/<archiveId>/`. The bundle contains the copied `tumlog_yyyyMMdd.jsonl` files and `archive-manifest.json`.
   Publication is confirmed only after the bundle and archive-root directory entries are flushed to disk (Linux `fsync`; Windows has no directory flush and relies on NTFS metadata journaling). When a run creates the archive root itself (for example a tenant's first `tenants/<tenantId>` root), each newly created directory is committed to its parent before the bundle is written, so no manual provisioning step is needed; the purge guard also flushes the archive root's parent. The purge guard repeats that flush before trusting a bundle, and ignores bundles or files that are filesystem links leading outside the archive root.
4. **Retention Purge Archive Guard (Configurable, Default Off):** Live segment deletion stays strictly in the retention purge path (`WormRetentionPurger`), honoring `WormRetentionDays` and `IRetentionFreezePolicy`. When `Siem:WormArchive:RequireArchiveBeforePurge` is enabled (`true`), retention purge **fails closed and refuses** to delete any expired segment unless a valid, hash-verified archive manifest and intact archived segment file with matching size and SHA-256 exist in `ArchiveDirectory`.
   Each new retention anchor is committed with a ledger-directory flush before its segment is deleted, and the deletion is flushed before the next anchor is written; an unconfirmed flush stops the purge.
   Independently of the guard, purge refuses a segment whose last entry does not match its sealed `.checkpoint.json` or the first entry of the next segment, and waits for any running chain verification of that ledger directory (one process).
5. **Never-Sealed Tail Is Not Certified:** A bundle's own bytes can verify end to end and still end where an attacker cut them: only a sealed `.checkpoint.json` records, independently of the bundle, where a day's segment ends. By default a segment with no valid checkpoint is never copied (the run reports it under `unsealedEligibleSegments`). `ledger archive --bundle-unsealed-tail` (library: `bundleUnsealedTail`) bundles trailing segments that have **no checkpoint sidecar at all**; a sidecar that exists but does not match the file is a discrepancy and still refuses. Only a trailing run can be an unsealed tail: an unsealed segment followed by a sealed one stays an unsealed failure. The manifest of such a range carries `"tailSealed": false` (part of the manifest digest and signature; a manifest without the field is read as sealed, because older tools only archived sealed segments). A drill on it reports every in-bundle check as usual but never passes: `passed` is `false`, `verificationStatus` is `UnverifiedTail`, the finding is `TAIL_UNSEALED_NO_END_WITNESS` (severity `Warning`, on the last segment), the CLI exits `1` and the summary says the bundle is not certified. Guarded purge never accepts the bundle as archive evidence, and the archiver does not count its segments as archived, so a later run with `--include-archived` after the segments were sealed produces a sealed bundle. Sealed ranges behave exactly as before and keep their digests.
6. **WORM Audit Trail:** API-driven and background operations append audit events to the tenant's live WORM ledger: an archive run that copies segments writes `WORM.ARCHIVE.COMPLETED` and one that fails or is refused writes `WORM.ARCHIVE.FAILED`, but a successful sweep that finds no eligible segment writes no event (the absence of `WORM.ARCHIVE.COMPLETED` does not show that a sweep did not run); every DR drill that returns a report writes `WORM.DR.DRILL.PASSED` or `WORM.DR.DRILL.FAILED` (a drill that throws, for example when its report cannot be written after the restore began, is cleaned up but writes no DR event, so the absence of an event does not show that no drill ran); every non-dry retention purge, and any dry run that finds refusals or errors, writes `WORM.RETENTION.PURGE.COMPLETED`, `WORM.RETENTION.PURGE.REFUSED` or `WORM.RETENTION.PURGE.FAILED`. If an outcome event cannot be appended after the operation already committed, the archive, report or purge result is still returned, with `auditRecordingError` set; the `STARTED` event written before a purge deletes anything stays fail-closed.

---

## 2. Configuration (`Siem:WormArchive`)

Configure cold archiving in `appsettings.json` or via environment variables (`Siem__WormArchive__*`):

```json
{
  "Siem": {
    "StorageDirectory": "/var/lib/tum-siem/tum_logs",
    "WormRetentionDays": 90,
    "WormArchive": {
      "Enabled": true,
      "ArchiveDirectory": "/mnt/worm-archive",
      "DrDrillRootDirectory": "/var/lib/tum-siem/dr-drills",
      "ArchiveAfterDays": 30,
      "CheckIntervalMinutes": 60,
      "RequireArchiveBeforePurge": true,
      "AutoPurgeExpiredSegments": false
    }
  }
}
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `Siem:WormArchive:Enabled` | `bool` | `false` | Starts `WormArchiveBackgroundService` to periodically archive aged sealed segments across all tenants. Manual admin API archiving works whenever `ArchiveDirectory` is set. |
| `Siem:WormArchive:ArchiveDirectory` | `string` | *(unset)* | Local filesystem or mounted NFS / object-gateway root directory. Must be completely separate from `Siem:StorageDirectory` (nested or overlapping paths fail closed). |
| `Siem:WormArchive:DrDrillRootDirectory` | `string` | `<ArchiveDirectory>/.dr-drills` | Isolated staging directory for API-triggered DR drills. Must never overlap with `Siem:StorageDirectory` or an archive bundle. |
| `Siem:WormArchive:ArchiveAfterDays` | `int` | `30` | Minimum Gregorian UTC calendar age in days (`0..36500`) before a sealed prior-day segment is copied to cold archive. |
| `Siem:WormArchive:CheckIntervalMinutes` | `int` | `60` | Background worker polling interval in minutes (`1..1440`). |
| `Siem:WormArchive:RequireArchiveBeforePurge` | `bool` | `false` | When `true`, retention purge refuses to delete any expired segment that is not verified-archived (size + SHA-256 + valid manifest). |
| `Siem:WormArchive:AutoPurgeExpiredSegments` | `bool` | `false` | When `true` alongside `Enabled=true`, runs retention purge after each background archive sweep (honoring `RequireArchiveBeforePurge`, contiguous-prefix chain continuity, and `IRetentionFreezePolicy`). |
| `Siem:WormArchive:RequireSignedManifests` | `bool` | `false` | When `true`, DR drills fail closed on unsigned manifests and require a valid ECDSA signature from a trusted custody key. |
| `Siem:WormArchive:TrustedManifestPublicKeysSpkiBase64` | `string[]` | `[]` | Additional base64-encoded SubjectPublicKeyInfo DER public keys trusted alongside the active `IKeyCustody` key during DR drills (supports key rotation). |

### Multi-Tenant Directory Layout

- **Default tenant:** `<ArchiveDirectory>/<archiveId>/`
- **Non-default tenants (`Siem:Tenancy:Enabled=true`):** `<ArchiveDirectory>/tenants/<tenantId>/<archiveId>/`
- Tenant admins are strictly confined to their own tenant's ledger and archive directory.

---

## 3. Storage Targets (Direct S3 Object Lock, LAN MinIO/Garage, & Mounted NAS)

### 3.1 Direct S3 & LAN S3-Compatible Object Storage (`S3WormArchiveTarget`)

`S3WormArchiveTarget` (`IWormArchiveTarget`) provides native, zero-reflection (Native AOT) `HttpClient` + AWS SigV4 archival directly to **AWS S3** (with Object Lock `Compliance` or `Governance` retention headers) and **on-premises LAN S3-compatible servers** (**MinIO**, **Garage**) without requiring a local staging directory or FUSE mount.

- **S3 Purge Verification Guarantees:** When `RequireArchiveBeforePurge` is `true`, `WormRetentionPurger` verifies each candidate segment individually before authorizing its deletion: `S3WormArchiveTarget` loads the sweep inventory, rejects any unsealed-tail manifest (`!tailSealed`), verifies the live `archive-manifest.json`, performs `HeadObject` (`Content-Length` + `x-amz-meta-sha256`), and **streams and SHA-256 hashes the archived segment body (`GET`)** to confirm the stored bytes match the live segment before `WormRetentionPurger` deletes it. Object Lock `x-amz-object-lock-mode` and `x-amz-object-lock-retain-until-date` headers are applied on `PutObject`, while bucket-level Object Lock enforcement must be enabled on the S3/MinIO bucket itself.
- **Credential Configuration:** Never place literal secrets or `${...}` placeholders in `appsettings.json` (ASP.NET Core does not expand `${...}` syntax). Supply `AccessKeyId` and `SecretAccessKey` via environment variables `Siem__WormArchive__S3__AccessKeyId` and `Siem__WormArchive__S3__SecretAccessKey` (or a secret store).

#### AWS S3 (Object Lock Compliance — Thai CCA Sec 26)

```json
{
  "Siem": {
    "WormArchive": {
      "Enabled": true,
      "ArchiveAfterDays": 30,
      "RequireArchiveBeforePurge": true,
      "AutoPurgeExpiredSegments": false,
      "S3": {
        "BucketName": "tum-siem-worm-archive",
        "Region": "ap-southeast-1",
        "UsePathStyle": false,
        "Prefix": "tum-worm-archive",
        "ObjectLockMode": "Compliance",
        "ObjectLockRetentionDays": 90
      }
    }
  }
}
```

#### On-Premises LAN MinIO / Garage (`Endpoint` + `UsePathStyle: true`)

Use `https://` for LAN S3 endpoints so SigV4 credentials, manifests, and audit payloads are protected in transit (trust your internal CA certificate on the SIEM host).

```json
{
  "Siem": {
    "WormArchive": {
      "Enabled": true,
      "ArchiveAfterDays": 30,
      "RequireArchiveBeforePurge": true,
      "AutoPurgeExpiredSegments": false,
      "S3": {
        "BucketName": "siem-worm-archive",
        "Region": "us-east-1",
        "Endpoint": "https://minio.lan.example:9000",
        "UsePathStyle": true,
        "Prefix": "tum-worm-archive",
        "ObjectLockMode": "Compliance",
        "ObjectLockRetentionDays": 90
      }
    }
  }
}
```

- **Multi-Tenant Prefix Isolation:** Default tenant bundles write to `<Prefix>/<archiveId>/`; non-default tenants write to `<Prefix>/tenants/<tenantId>/<archiveId>/`.
- **Atomic Publication Barrier & Sink Separation:** Segments are uploaded first with `x-amz-meta-sha256` and `x-amz-checksum-sha256` (`x-amz-sdk-checksum-algorithm: SHA256`), and `archive-manifest.json` is uploaded last. `StorageSinkType.AwsS3ObjectLock` in `LogSinkDispatcher` (per-entry real-time dispatch) remains explicitly unimplemented (`UNIMPLEMENTED_SINK`); only the sealed daily cold archive path (`S3WormArchiveTarget`) is implemented.
- **S3 DR Drill Procedure:** `POST /api/worm/archive/dr-drill` requires a local or mounted directory target and returns `503 Service Unavailable` (`InvalidOperationException`) when `Siem:WormArchive:S3` is active. To execute a DR drill on an S3 bundle, download the bundle prefix (`<Prefix>/<archiveId>/`) to an isolated local staging directory (e.g., via `aws s3 sync` or `mc cp --recursive`) and run `dotnet Tum.Siem.Server.dll ledger dr-drill --archive <downloaded-bundle-dir> --restore <empty-dir> ...`.

### 3.2 LAN Shared Drives (SMB/CIFS/NFS) & `Mutable Backup` Guardrails

When `DirectoryWormArchiveTarget` points to a mounted network share (`SMB`/`CIFS`/`NFS` on Linux `/proc/mounts` or Windows UNC/network drives):

- **Explicit `Mutable Backup` Classification (EI-VS Rule 1):** `DirectoryWormArchiveTarget` detects network shares and classifies them as **`Mutable Backup`** (`StorageClassification = MutableBackup`), because standard SMB/NFS shares do not enforce protocol-level WORM Object Lock.
- **Directory `fsync` Compatibility:** `DirectoryWormArchiveTarget` opts into `DirectoryDurability.Flush(dir, allowUnsupportedNetworkShareFsync: true)` only when `IsNetworkShareMount` is `true`, handling Linux `EINVAL` (22) and `EOPNOTSUPP`/`ENOTSUP` (95) returned by CIFS/SMB and some NFS mounts on directory `fsync(2)` without weakening local filesystem durability (`EIO`, `EROFS`, and all `WormRetentionPurger` directory flushes always fail closed).
- **Recommended NAS WORM / Immutable Snapshot Settings:**
  - **Synology DSM:** Enable **WriteOnce** (WORM shared folder in Compliance mode) or immutable Btrfs snapshots on the archive share.
  - **TrueNAS SCALE / CORE:** Use **ZFS Immutable Snapshots** with scheduled snapshot locking, or enable the built-in **MinIO S3 Object Lock** service and use `S3WormArchiveTarget` instead of SMB/NFS.
  - **QNAP QTS / QuTS hero:** Enable **WORM Shared Folder** (Enterprise/Compliance mode) on the archive volume.
- **`AutoPurgeExpiredSegments = false` Guidance:** Keep `AutoPurgeExpiredSegments` set to `false` when archiving to a mutable NAS mount (or any staging directory mirrored offsite). Only run manual retention purge after verifying NAS WORM/snapshot lock or completing an independent DR drill on the target copy.
- **Protocol Policy (Plain FTP Rejected, SFTP Deferred):**
  - **Plain FTP is explicitly rejected** — cleartext credentials, no transport integrity, and no WORM/immutability guarantees.
  - **SFTP is deferred** — SSH file transfer provides mutable POSIX file semantics without native Object Lock or atomic bucket retention policies; SMEs should use LAN MinIO/Garage (`S3WormArchiveTarget`) or SMB/NFS backed by NAS WORM/immutable snapshots.

---

## 4. Admin API Endpoints (Permission-Based RBAC)

All endpoints live under `/api/worm/archive`, require authentication (`401 Unauthorized` otherwise), and authorize by permission, not by role name: each route requires the permission listed below (`403 Forbidden` otherwise). With the default role permissions only `Admin` holds `compliance:write` and `infra:operate`, so `SocAnalyst` and `ComplianceAuditor` receive `403`; an administrator who grants either permission to another user also grants access to the matching routes.

| Method & Route | Required Permission | Purpose |
| :--- | :--- | :--- |
| `GET /api/worm/archive/status` | `compliance:write` (Admin by default) | Returns archive configuration, retention settings, and recent archive summaries. |
| `GET /api/worm/archive/list` | `compliance:write` (Admin by default) | Lists manifest-validated bundle summaries for the caller's tenant (manifest schema and SHA-256 checked; segment files are not read). Run a DR drill to verify a bundle's contents. Guarded purge does not rely on this listing: it applies the DR drill's read-only verification to the whole bundle (manifest inside the bundle, no undeclared segment files, every declared segment's size and SHA-256, and every record's hash, link and Merkle root) and re-hashes the exact archived file before each deletion. |
| `POST /api/worm/archive/run` | `compliance:write` (Admin by default) | Triggers a manual copy-only archive run (`{ "archiveAfterDays": 30, "includeAlreadyArchived": false }`). Returns `503` if `ArchiveDirectory` is unconfigured. |
| `POST /api/worm/archive/dr-drill` | `compliance:write` (Admin by default) | Restores `{ "archiveId": "archive-...", "keepRestoredFiles": false }` into a fresh isolated directory, verifies all hashes, Merkle chain, and sequence continuity, writes a signed-off JSON report, and records the result in the WORM ledger. Rejects path-traversing `archiveId` values with `400`, and returns `503` when `Siem:WormArchive:S3` is configured (use CLI `ledger dr-drill` on a downloaded bundle). |
| `POST /api/worm/archive/retention/purge` | `infra:operate` (Admin by default) | Evaluates and optionally deletes expired live segments (`{ "dryRun": true }`). Returns `409 Conflict` whenever the purge does not succeed: `refusedUnarchivedSegments` lists the segments the archive guard (`RequireArchiveBeforePurge=true`) actually refused, and `errors` lists purge errors. An expired segment under a legal hold or retention freeze is skipped before the archive check and reported in `skippedFrozenSegments` (with `200 OK` when nothing else fails), even if it is unarchived. |

---

## 5. Offline CLI Commands (`ledger archive` & `ledger dr-drill`)

Run directly against `Tum.Siem.Server.dll` without starting the web host:

### Create a Cold Archive Bundle

The archive command coordinates with retention purge and with ledger writers only inside its own process. Before running it against a ledger that a running server can write to, stop every server instance that can purge or append to that ledger and wait for it to exit (all writers drained, not only purges disabled) until the command finishes. A restart with scheduled purging disabled is not enough: the restarted server still appends, and a batch that selected the previous day's file just before UTC midnight can finish after the command has sealed it, which changes the file's length, invalidates its checkpoint, and makes every later archive run refuse that segment. If the server must stay online, use the tenant archive API (`POST /api/worm/archive/run`) instead, which seals through the live chain. Editing configuration does not disable a running worker, which keeps the options it started with, and blocking new purge requests does not stop a purge already in progress; either can delete a segment the command has listed but not yet copied. Editing configuration does not disable a running worker, which keeps the options it started with, and blocking new purge requests does not stop a purge already in progress; either can delete a segment the command has listed but not yet copied. The `--archive` directory's parent must already exist (only the archive root itself is created), so a retry can make the new entry durable. The server's `Siem:WormArchive:ArchiveDirectory` has the same requirement (the parent of the configured directory must exist before the first archive run). Without `--key-path` the manifest carries only its SHA-256 digest, not an ECDSA signature. `--bundle-unsealed-tail` additionally bundles trailing segments that were never sealed into a range whose manifest says `"tailSealed": false`; such a bundle is unverified at its end and is not certified (Operational Semantics item 5).

```bash
dotnet Tum.Siem.Server.dll ledger archive \
  --storage /var/lib/tum-siem/tum_logs \
  --archive /mnt/worm-archive \
  --after-days 30 \
  --key-path /var/lib/tum-siem/tum_logs/keys/ledger-signing.p8
```

### Execute an Isolated DR Restore-and-Verify Drill

```bash
dotnet Tum.Siem.Server.dll ledger dr-drill \
  --archive /mnt/worm-archive/archive-20261210010000-a1b2c3d4 \
  --restore /tmp/dr-drill-20261210 \
  --report /var/log/tum-siem/dr-drill-20261210.json \
  --key-path /var/lib/tum-siem/tum_logs/keys/ledger-signing.p8 \
  --require-signature
```

`--key-path` alone only supplies the key that signs the report and the trusted public key; it does not require the archive manifest to be signed, so an unsigned but otherwise valid manifest would still yield a passing, signed report that does not establish the archive's custody. `--require-signature` makes the drill fail unless the manifest carries a signature from the custody key given by `--key-path`: `MANIFEST_SIGNATURE_MISSING` is reported only for an unsigned manifest, while a manifest signed by a different key (for example an older custody key after a rotation) fails with `MANIFEST_SIGNER_UNTRUSTED`; when you see that code, check which custody key signed the archive and supply that key. Without it (unsigned compatibility) an unsigned bundle can pass; use that form only for legacy bundles you accept as unsigned.

- **HMAC-Keyed Ledgers (Hash v3):** Export the same base64 key used by the server in `Siem__Ledger__HmacKey` before running either command. Keys are never accepted as command-line arguments.
- **Exit Codes:**
  - `0`: Archive succeeded / DR drill **PASSED** (0 missing, 0 tampered, 0 gaps, intact Merkle chain and manifest).
  - `1`: Archive failed / DR drill **FAILED** (any tamper, missing segment, reorder, sequence gap, manifest corruption, or I/O error).
  - `2`: Invalid CLI arguments or malformed `Siem__Ledger__HmacKey`.

---

## 6. Reading & Verifying the DR Drill JSON Report

Every DR drill writes an atomic, signed-off JSON report (`dr-drill-report.json` by default, or the path supplied to `--report`). The drill refuses a report path that already exists; it never overwrites a file:

```json
{
  "schemaVersion": 1,
  "drillId": "dr-drill-20261210061500-9f8e7d6c",
  "executedAtUtc": "2026-12-10T06:15:00.1000000+00:00",
  "completedAtUtc": "2026-12-10T06:15:00.4120000+00:00",
  "archiveId": "archive-20261210010000-a1b2c3d4",
  "tenantId": "default",
  "toolVersion": "1.0.0",
  "passed": true,
  "manifestValid": true,
  "manifestSignatureVerified": true,
  "allFileHashesValid": true,
  "merkleChainValid": true,
  "sequenceContinuous": true,
  "tailSealed": true,
  "verificationStatus": "Passed",
  "expectedSegmentCount": 3,
  "restoredSegmentCount": 3,
  "verifiedSegmentCount": 3,
  "missingSegmentCount": 0,
  "tamperedCount": 0,
  "gapCount": 0,
  "expectedRecordCount": 1200,
  "verifiedRecordCount": 1200,
  "expectedFirstRecordSeq": 1,
  "expectedLastRecordSeq": 1200,
  "verifiedFirstRecordSeq": 1,
  "verifiedLastRecordSeq": 1200,
  "expectedChainHeadHash": "...",
  "recomputedChainHeadHash": "...",
  "expectedMerkleRoot": "...",
  "recomputedMerkleRoot": "...",
  "summary": "DR drill PASSED: restored and verified 3/3 segment(s) and 1200 record(s) with 0 gaps, 0 tampered, 0 missing.",
  "segmentResults": [],
  "findings": [],
  "reportSha256": "...",
  "signedByKeyId": "...",
  "signatureAlgorithm": "ECDSA-P256-SHA256",
  "publicKeySpkiBase64": "...",
  "reportSignatureBase64": "..."
}
```

### Key Pass/Fail Criteria

A DR drill passes (`"passed": true`, CLI exit code `0`) **only** when all of the following hold simultaneously:
- `manifestValid == true` and `manifestSignatureVerified != false`
- `allFileHashesValid == true` (every restored segment matches manifest `sizeBytes` and `sha256`)
- `merkleChainValid == true` (`recomputedChainHeadHash == expectedChainHeadHash` and `recomputedMerkleRoot == expectedMerkleRoot`)
- `tailSealed == true` (the range's last segment was sealed when archived; `false` yields `verificationStatus` `UnverifiedTail`, never a pass, see Operational Semantics item 5). `verificationStatus` is output-only: `Passed`, `UnverifiedTail` or `Failed`.
- `sequenceContinuous == true` (the number of records *observed* in the restored segments equals the manifest's record count, and the observed first/last sequence numbers match the manifest bounds). This is about presence, not integrity: a record that fails its hash, link, or Merkle check still occupies its sequence position, so it lowers `verifiedRecordCount` (and raises `merkleChainValid == false` / chain findings) without producing gaps. Read `verifiedRecordCount` and `gapCount` separately so a chain failure is not diagnosed as missing records.
- `missingSegmentCount == 0`, `tamperedCount == 0`, `gapCount == 0`, and `findings` is empty.

### Finding Codes & Operator Response

| Finding Code | Meaning | Operator Action |
| :--- | :--- | :--- |
| `MANIFEST_MISSING` / `MANIFEST_INVALID_JSON` / `MANIFEST_TAMPERED` | `archive-manifest.json` was removed, truncated, or modified after archiving. | Quarantine the archive copy, compare against secondary/offsite replica, and open a security incident. |
| `MANIFEST_SIGNATURE_INVALID` / `MANIFEST_SIGNER_UNTRUSTED` / `MANIFEST_SIGNATURE_MISSING` | ECDSA P-256 custody signature failed verification, was produced by a key outside the trusted custody key set, or was absent when `RequireSignedManifests` / `--require-signature` is enabled. | Verify `publicKeySpkiBase64` against the authoritative custody public key; treat bundle as untrusted. |
| `MANIFEST_INVALID_COUNTS` | Manifest declared negative sizes/counts or inconsistent sequence bounds. | Reject bundle immediately before file restoration; investigate manifest tampering. |
| `SEGMENT_PATH_INVALID` | Manifest attempted path traversal or referenced a non-ledger filename. | Reject bundle immediately; investigate archive target compromise. |
| `SEGMENT_MISSING` / `SEGMENT_RESTORE_IO_ERROR` | A manifest-declared `tumlog_yyyyMMdd.jsonl` file is absent or unreadable during restore. | Restore the missing segment from secondary backup or live storage (if still in retention); do not purge live storage. |
| `RECORD_TAMPERED` / `RECORD_PARSE_ERROR` / `SEGMENT_HASH_MISMATCH` | One or more bytes were modified in a restored segment. For record-level findings (`RECORD_TAMPERED`, `RECORD_PARSE_ERROR`) `fileName`, `byteOffset`, `lineNumber`, and `sequenceNumber` pinpoint the failing record. A file-level `SEGMENT_HASH_MISMATCH` that no record-level finding explains (for example a same-length change) reports `byteOffset` 0 as a placeholder: it cannot identify the changed byte and sets neither `lineNumber` nor `sequenceNumber`, so compare the file against an intact copy to locate the difference. | Preserve the tampered copy as forensic evidence, check storage access logs, and verify whether the live or secondary copy still matches `expectedSha256`. |
| `CHAIN_LINK_BROKEN` / `MERKLE_ROOT_MISMATCH` / `SEGMENT_ORDER_INVALID` | Segments or records were reordered, dropped, or spliced. | Compare `expectedChainHeadHash` / `expectedMerkleRoot` against externally stored signed ledger checkpoints (`POST /api/audit/ledger-checkpoint`). |
| `TAIL_UNSEALED_NO_END_WITNESS` | The bundle was archived with `--bundle-unsealed-tail` and its last segment was never sealed, so no checkpoint outside the bundle witnesses where the range ends. Every other check can pass; `verificationStatus` is `UnverifiedTail` and `passed` is `false`. | Do not certify the recovery. Seal the live segment (a normal archive run does this), then archive again with `--include-archived` and drill the new bundle; until then treat the end of the range as unverified. |
| `HASH_VERSION_DOWNGRADE` | An unkeyed v1/v2 entry appeared after HMAC-keyed v3 entries. | Treat as active tampering attempt; verify `Siem__Ledger__HmacKey` custody. |
| `SEQUENCE_GAP` / `RECORD_COUNT_MISMATCH` / `SEGMENT_SEQUENCE_MISMATCH` | Record count or per-segment / global sequence continuity broke across segments. | Investigate truncated segment tail, altered manifest bounds, or omitted segment; do not certify DR recovery until gaps = 0. |

### Independent Report Integrity Verification

- **Digest Check:** `WormDrDrillReport.VerifyReportSha256()` is a library method, not a command: no CLI verb re-verifies a saved report (the drill command only prints the digest when it runs a drill). It recomputes `ComputeReportSha256()` (length-prefixed canonical payload excluding `reportSha256` and signature fields) and confirms equality with `reportSha256`, and it also rejects a structurally invalid report, such as a negative `omittedFindingCount`, which the canonical payload does not carry (so the digest and the signature alone would still match). Do not stop at recomputing the digest by hand. The digest is unkeyed, so on its own it detects accidental change only, never authenticity.
- **Signature Check (only after the digest check passed):** The verification key must come from an authoritative source outside the report, such as the custody key inventory or the key that was recorded when custody was provisioned. `publicKeySpkiBase64` is part of the file being verified: anyone able to replace the saved report can re-sign it under their own key, and that signature verifies against the key embedded next to it. If you use the embedded key, first require that it is an exact match for the trusted key; otherwise treat the report as unauthenticated. An unsigned report (no `reportSignatureBase64`) is not authenticated either, however its digest checks out.
- **Runnable example** (a small .NET 8 console program referencing `Tum.Log`; pass the saved report path and the trusted SPKI public key, base64, obtained out of band). It exits non-zero on any failure, including a report that carries a negative `omittedFindingCount`, which `VerifyReportSha256()` rejects before the signature is looked at:

```csharp
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

var report = JsonSerializer.Deserialize(File.ReadAllBytes(args[0]), TumLogJsonSerializerContext.Default.WormDrDrillReport);
string trustedSpkiBase64 = args[1]; // from the custody key inventory, never from the report

if (report is null || !report.VerifyReportSha256())
{
    Console.Error.WriteLine("REJECTED: digest mismatch or structurally invalid report");
    return 1;
}

if (string.IsNullOrWhiteSpace(report.ReportSignatureBase64) || report.SignatureAlgorithm != "ECDSA-P256-SHA256" ||
    !CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(report.PublicKeySpkiBase64 ?? ""), Convert.FromBase64String(trustedSpkiBase64)))
{
    Console.Error.WriteLine("REJECTED: unsigned, wrong algorithm, or embedded key is not the trusted custody key");
    return 1;
}

using var ecdsa = ECDsa.Create();
ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(trustedSpkiBase64), out _);
bool signed = ecdsa.VerifyData(Encoding.UTF8.GetBytes(report.ComputeCanonicalPayload()),
    Convert.FromBase64String(report.ReportSignatureBase64), HashAlgorithmName.SHA256);
Console.WriteLine(signed ? "OK: report authentic" : "REJECTED: signature invalid");
return signed ? 0 : 1;
```

---

## 7. Known Limits (Not Closed By This Code)

These are properties of the design, stated so no one relies on more than is provided:

1. **The window between the last verification and the unlink is not covered.** Guarded purge re-hashes the archived copy it selected and then scans the live segment, writes the retention anchor, flushes the ledger directory and unlinks the segment. The re-hash proves the archived bytes matched at that moment; it does not prove they are still held when the live segment is deleted. On mutable storage (a plain directory, NFS without a lock) the copy used as purge evidence can be altered or removed in that interval. Closing it needs storage that cannot change the copy once written (for example S3 Object Lock in Compliance mode, or an array-level WORM snapshot) **on the directory the guard reads**: Object Lock on a separate offsite replica does not protect the local copy the guard checks (see the note in section 3).
2. **A later checkpoint is not used to vouch for an unreadable pending segment.** When a retention purge was interrupted and the segment left behind cannot be read or replayed up to the committed anchor, sealing, verification and purge do not fall back to a later segment's checkpoint to carry on. They fail closed (nothing after it is sealed and purge stops) until an operator repairs or restores that segment. Appends are blocked only when the ledger loads at startup with that segment unreadable; if it becomes unreadable while the service is running, sealing and purge stop but new entries are still accepted until the next restart. This is deliberate: skipping an unreadable segment would let lost records pass as sealed history. Operator remedy: restore the unreadable segment from its archived bundle (or a backup of the ledger directory), restart the service so the ledger reloads and replays the restored segment (a running process does not re-read it), then re-run the failed operation; if no copy exists, the lost range cannot be vouched for and has to be treated as a documented gap by the operator, outside this code.
3. **A never-sealed tail has no independent end witness.** See Operational Semantics item 5: it can be bundled only on request, is reported as unverified at its end and is never purge evidence.
4. **A bundle's verdict is for the whole bundle, not per segment.** A bundle that holds sealed segments followed by an unsealed tail (`tailSealed=false`) reports `UnverifiedTail` and `passed=false` as a whole, even though the sealed prefix verified on its own; no per-segment verdict is emitted and the purge guard refuses the bundle as evidence for every segment in it. To get purge evidence for the sealed prefix, archive it on its own (a normal archive run without `--bundle-unsealed-tail`) and drill that bundle.
5. **The web audit WORM mirror makes one append attempt per record and has no retry or sweep.** A record whose mirror is `Unconfirmed` or `Failed` is not re-appended later (the reported `attemptCount` is always 1), so the ledger never receives the same web audit entry twice from this path; the cost is that an undelivered mirror stays undelivered and is visible only through the in-memory `wormMirror` status and `wormMirrorUndeliveredCount` until the process restarts. If a retry path is added it must be idempotent. The cold-archive sweep copies ledger segments and does not touch this mirror.
