// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Trust.Security.Core.Models.Logging
{
    /// <summary>
    /// Durability and immutability classification of a WORM archive storage target per EI-VS Rule 1.
    /// </summary>
    public enum WormArchiveStorageClassification
    {
        /// <summary>Local filesystem directory with POSIX/NTFS directory durability.</summary>
        LocalFilesystem = 0,

        /// <summary>Mounted network share (SMB/CIFS/NFS) or mutable object storage; labeled as Mutable Backup.</summary>
        MutableBackup = 1,

        /// <summary>S3-compatible object storage with Object Lock Compliance mode enabled.</summary>
        ImmutableObjectLock = 2
    }

    /// <summary>
    /// Per-segment cryptographic inventory recorded inside a <see cref="WormArchiveManifest"/>.
    /// </summary>
    public sealed class WormArchiveSegmentManifest
    {
        public string FileName { get; set; } = string.Empty;
        public string SegmentDateUtc { get; set; } = string.Empty;
        public long SizeBytes { get; set; }
        public string Sha256 { get; set; } = string.Empty;
        public long RecordCount { get; set; }
        public long FirstRecordSeq { get; set; }
        public long LastRecordSeq { get; set; }
        public DateTimeOffset? FirstRecordTimestampUtc { get; set; }
        public DateTimeOffset? LastRecordTimestampUtc { get; set; }
        public string InitialPreviousEntryHash { get; set; } = string.Empty;
        public string InitialMerkleRoot { get; set; } = string.Empty;
        public string FirstEntryHash { get; set; } = string.Empty;
        public string LastEntryHash { get; set; } = string.Empty;
        public string MerkleRoot { get; set; } = string.Empty;
    }

    /// <summary>
    /// Immutable manifest describing an archived set of sealed WORM ledger segments.
    /// Written atomically alongside the copied segments as <c>archive-manifest.json</c>.
    /// </summary>
    public sealed class WormArchiveManifest
    {
        public const int CurrentSchemaVersion = 1;
        public const string ManifestFileName = "archive-manifest.json";

        public int SchemaVersion { get; set; } = CurrentSchemaVersion;
        public string ArchiveId { get; set; } = string.Empty;
        public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
        public string TenantId { get; set; } = "default";
        public string ArchiveToolVersion { get; set; } = "1.0.0";
        public string HashMode { get; set; } = "sha256";
        public string InitialPreviousEntryHash { get; set; } = string.Empty;
        public string InitialMerkleRoot { get; set; } = string.Empty;
        public string ChainHeadHash { get; set; } = string.Empty;
        public string MerkleRoot { get; set; } = string.Empty;
        public long TotalRecordCount { get; set; }
        public long FirstRecordSeq { get; set; }
        public long LastRecordSeq { get; set; }
        public DateTimeOffset? FirstRecordTimestampUtc { get; set; }
        public DateTimeOffset? LastRecordTimestampUtc { get; set; }
        public List<WormArchiveSegmentManifest> Segments { get; set; } = new();

        /// <summary>
        /// Whether the last segment of this range was sealed (a valid <c>.checkpoint.json</c>) when it was archived, so
        /// an independent witness recorded the range's end. <c>false</c> marks a range whose tail was never sealed: its
        /// bytes can be internally consistent, but nothing outside the bundle vouches that its end was not cut off, so a
        /// drill reports it as unverified at the end and never as a plain pass. A manifest without the field predates
        /// the option, which only ever archived sealed segments, so it reads as <c>true</c>.
        /// </summary>
        public bool TailSealed { get; set; } = true;

        /// <summary>SHA-256 digest of <see cref="ComputeCanonicalPayload"/> (hex, lowercase).</summary>
        public string ManifestSha256 { get; set; } = string.Empty;

        /// <summary>Optional custody signature fields when signed via <c>IKeyCustody</c>.</summary>
        public string? SignedByKeyId { get; set; }
        public string? SignatureAlgorithm { get; set; }
        public string? PublicKeySpkiBase64 { get; set; }
        public string? ManifestSignatureBase64 { get; set; }

        /// <summary>
        /// Deterministic canonical representation of all manifest fields (excluding <see cref="ManifestSha256"/>
        /// and signature fields) used for both SHA-256 integrity hashing and optional ECDSA signing.
        /// </summary>
        public string ComputeCanonicalPayload()
        {
            var sb = new StringBuilder(1024);
            void Field(string? v)
            {
                if (string.IsNullOrEmpty(v))
                {
                    sb.Append("0:|");
                }
                else
                {
                    sb.Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v).Append('|');
                }
            }

            void Num(long n) => Field(n.ToString(CultureInfo.InvariantCulture));
            void Ts(DateTimeOffset? dt) => Field(dt?.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

            Field("tum-worm-archive-manifest/v1");
            Num(SchemaVersion);
            Field(ArchiveId);
            Ts(CreatedAtUtc);
            Field(TenantId);
            Field(ArchiveToolVersion);
            Field(HashMode);
            Field(InitialPreviousEntryHash);
            Field(InitialMerkleRoot);
            Field(ChainHeadHash);
            Field(MerkleRoot);
            Num(TotalRecordCount);
            Num(FirstRecordSeq);
            Num(LastRecordSeq);
            Ts(FirstRecordTimestampUtc);
            Ts(LastRecordTimestampUtc);

            var segs = Segments ?? new List<WormArchiveSegmentManifest>();
            Num(segs.Count);
            foreach (var seg in segs)
            {
                if (seg == null)
                {
                    throw new InvalidOperationException("Archive manifest contains a null segment entry.");
                }

                Field(seg.FileName);
                Field(seg.SegmentDateUtc);
                Num(seg.SizeBytes);
                Field(seg.Sha256);
                Num(seg.RecordCount);
                Num(seg.FirstRecordSeq);
                Num(seg.LastRecordSeq);
                Ts(seg.FirstRecordTimestampUtc);
                Ts(seg.LastRecordTimestampUtc);
                Field(seg.InitialPreviousEntryHash);
                Field(seg.InitialMerkleRoot);
                Field(seg.FirstEntryHash);
                Field(seg.LastEntryHash);
                Field(seg.MerkleRoot);
            }

            if (!TailSealed)
            {
                // Only written for an unsealed tail, so every sealed manifest keeps its original digest and signature.
                Field("tail-unsealed");
            }

            return sb.ToString();
        }

        /// <summary>Returns true when <see cref="Segments"/> is non-null and contains no null entries.</summary>
        public bool HasNonNullSegments()
            => Segments != null && Segments.TrueForAll(static s => s != null);

        /// <summary>
        /// Structural checks the archive inventory (which can authorize purge) applies, matching what the DR drill
        /// rejects: safe, unique, chain-ordered segment names, non-negative sizes, and record counts that agree with
        /// their sequence bounds, and nonempty segments whose sequence ranges run on from one another from the manifest's first sequence.
        /// </summary>
        public bool HasValidStructure()
        {
            if (!HasNonNullSegments() || Segments.Count == 0 ||
                !AreSequenceBoundsValid(TotalRecordCount, FirstRecordSeq, LastRecordSeq))
            {
                return false;
            }

            // The drill numbers the bundle from the manifest's first sequence and each record continues the one before:
            // a nonempty segment must start where the previous one ended. An empty segment ([0,0]) does not advance it.
            long records = 0;
            long nextSeq = TotalRecordCount > 0 ? FirstRecordSeq : 0;
            for (int i = 0; i < Segments.Count; i++)
            {
                var seg = Segments[i];
                if (!LedgerFileOrder.IsSafeSegmentFileName(seg.FileName) ||
                    seg.SizeBytes < 0 ||
                    !AreSequenceBoundsValid(seg.RecordCount, seg.FirstRecordSeq, seg.LastRecordSeq) ||
                    seg.RecordCount > TotalRecordCount - records ||
                    (seg.RecordCount > 0 && seg.FirstRecordSeq != nextSeq) ||
                    (i > 0 && LedgerFileOrder.Comparer.Compare(Segments[i - 1].FileName, seg.FileName) >= 0))
                {
                    return false;
                }

                if (seg.RecordCount > 0)
                {
                    nextSeq = seg.LastRecordSeq + 1;
                }

                records += seg.RecordCount;
            }

            return records == TotalRecordCount;
        }

        internal static bool AreSequenceBoundsValid(long count, long firstSeq, long lastSeq)
        {
            if (count < 0)
            {
                return false;
            }

            if (count == 0)
            {
                return firstSeq == 0 && lastSeq == 0;
            }

            return firstSeq >= 1 && lastSeq >= firstSeq && (ulong)(lastSeq - firstSeq) + 1UL == (ulong)count;
        }

        /// <summary>Computes the canonical SHA-256 digest of this manifest.</summary>
        public string ComputeManifestSha256()
        {
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(ComputeCanonicalPayload()));
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        /// <summary>Verifies that <see cref="ManifestSha256"/> matches the recomputed canonical digest.</summary>
        public bool VerifyManifestSha256()
            => HasNonNullSegments()
               && !string.IsNullOrWhiteSpace(ManifestSha256)
               && string.Equals(ManifestSha256, ComputeManifestSha256(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Outcome of a cold archive run. Live segments are never moved or deleted by archiving.
    /// </summary>
    public sealed class WormArchiveRunResult
    {
        public bool Succeeded { get; set; }
        public string ArchiveId { get; set; } = string.Empty;
        public string? ManifestPath { get; set; }
        public int ArchivedSegmentCount { get; set; }
        public int SkippedAlreadyArchivedCount { get; set; }
        public int SkippedActiveOrNotAgedCount { get; set; }
        public long TotalRecordCount { get; set; }
        public long TotalBytesCopied { get; set; }
        public WormArchiveManifest? Manifest { get; set; }
        public List<string> PublishedArchiveIds { get; set; } = new();
        public List<string> UnsealedEligibleSegments { get; set; } = new();

        /// <summary>
        /// Segments bundled although they were never sealed (only with the unsealed-tail option): their range's manifest
        /// says <c>TailSealed = false</c>, so a drill reports it unverified at the end and it is never purge evidence.
        /// </summary>
        public List<string> UnsealedTailBundledSegments { get; set; } = new();

        public string Message { get; set; } = string.Empty;

        /// <summary>
        /// Set when the operation itself committed but its outcome could not be appended to the audit ledger: the result
        /// above is still what happened, and the audit gap needs operator follow-up.
        /// </summary>
        public string? AuditRecordingError { get; set; }
    }

    /// <summary>
    /// A structured integrity or continuity failure discovered during a DR restore-and-verify drill.
    /// </summary>
    public sealed class WormDrDrillFinding
    {
        public string Code { get; set; } = string.Empty;
        public string Severity { get; set; } = "Critical";
        public string? FileName { get; set; }
        public long? ByteOffset { get; set; }
        public int? LineNumber { get; set; }
        public long? SequenceNumber { get; set; }
        public string Message { get; set; } = string.Empty;
    }

    /// <summary>
    /// Verification outcome for one segment inside a DR drill report.
    /// </summary>
    public sealed class WormDrDrillSegmentResult
    {
        public string FileName { get; set; } = string.Empty;
        public bool Restored { get; set; }
        public bool Missing { get; set; }
        public bool SizeMatched { get; set; }
        public bool HashMatched { get; set; }
        public bool ChainValid { get; set; }
        public long ExpectedSizeBytes { get; set; }
        public long? ActualSizeBytes { get; set; }
        public string ExpectedSha256 { get; set; } = string.Empty;
        public string? ActualSha256 { get; set; }
        public long ExpectedRecordCount { get; set; }
        public long VerifiedRecordCount { get; set; }
        public long FirstRecordSeq { get; set; }
        public long LastRecordSeq { get; set; }
    }

    /// <summary>
    /// Signed-off JSON report emitted by a DR restore-and-verify drill, including its own canonical SHA-256 digest
    /// (<see cref="ReportSha256"/>) and optional ECDSA P-256 custody signature.
    /// </summary>
    public sealed class WormDrDrillReport
    {
        public const int CurrentSchemaVersion = 1;
        public const string DefaultReportFileName = "dr-drill-report.json";

        public int SchemaVersion { get; set; } = CurrentSchemaVersion;
        public string DrillId { get; set; } = string.Empty;
        public DateTimeOffset ExecutedAtUtc { get; set; } = DateTimeOffset.UtcNow;
        public DateTimeOffset CompletedAtUtc { get; set; } = DateTimeOffset.UtcNow;
        public string ArchiveId { get; set; } = string.Empty;
        public string TenantId { get; set; } = "default";
        public string ToolVersion { get; set; } = "1.0.0";
        public bool Passed { get; set; }
        public bool ManifestValid { get; set; }
        public bool? ManifestSignatureVerified { get; set; }
        public bool? ManifestEmbeddedSignatureValid { get; set; }
        public bool? ManifestTrustedSignerVerified { get; set; }
        public bool AllFileHashesValid { get; set; }
        public bool MerkleChainValid { get; set; }
        public bool SequenceContinuous { get; set; }

        /// <summary>
        /// Mirrors <see cref="WormArchiveManifest.TailSealed"/>. <c>false</c> means the drilled bundle's tail has no
        /// independent end witness; the drill then never passes (see <see cref="VerificationStatus"/>).
        /// </summary>
        public bool TailSealed { get; set; } = true;

        /// <summary>Finding code a drill reports for a bundle whose tail was never sealed.</summary>
        public const string TailUnsealedFindingCode = "TAIL_UNSEALED_NO_END_WITNESS";

        /// <summary>
        /// Output-only verdict: <c>Passed</c>, <c>UnverifiedTail</c> (every check that can run inside the bundle held, but
        /// its tail was never sealed, so the end is unverified; never certified), or <c>Failed</c>.
        /// </summary>
        public string VerificationStatus
            => Passed ? "Passed"
             : !TailSealed && ManifestValid && ManifestSignatureVerified != false && ManifestTrustedSignerVerified != false
               && AllFileHashesValid && MerkleChainValid && SequenceContinuous
               && MissingSegmentCount == 0 && TamperedCount == 0 && GapCount == 0
               && Findings != null && Findings.Count > 0 && Findings.TrueForAll(static f => f != null && f.Code == TailUnsealedFindingCode)
                 ? "UnverifiedTail"
                 : "Failed";

        public int ExpectedSegmentCount { get; set; }
        public int RestoredSegmentCount { get; set; }
        public int VerifiedSegmentCount { get; set; }
        public int MissingSegmentCount { get; set; }
        public int TamperedCount { get; set; }
        public long GapCount { get; set; }
        public long ExpectedRecordCount { get; set; }
        public long VerifiedRecordCount { get; set; }
        public long ExpectedFirstRecordSeq { get; set; }
        public long ExpectedLastRecordSeq { get; set; }
        public long VerifiedFirstRecordSeq { get; set; }
        public long VerifiedLastRecordSeq { get; set; }
        public string ExpectedChainHeadHash { get; set; } = string.Empty;
        public string RecomputedChainHeadHash { get; set; } = string.Empty;
        public string ExpectedMerkleRoot { get; set; } = string.Empty;
        public string RecomputedMerkleRoot { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
        public List<WormDrDrillSegmentResult> SegmentResults { get; set; } = new();
        public List<WormDrDrillFinding> Findings { get; set; } = new();

        /// <summary>
        /// Findings beyond <see cref="MaxRetainedFindings"/> that were counted but not kept, so a badly damaged archive
        /// cannot make the drill hold or serialize an unbounded list. The first findings keep their exact offsets;
        /// the failed verdict and the aggregate counts are unaffected.
        /// </summary>
        public long OmittedFindingCount { get; set; }

        /// <summary>The most findings one drill report retains.</summary>
        public const int MaxRetainedFindings = 1000;

        /// <summary>Canonical SHA-256 hash of this report (excluding <see cref="ReportSha256"/> and signature fields).</summary>
        public string ReportSha256 { get; set; } = string.Empty;

        /// <summary>Optional custody signature fields when signed via <c>IKeyCustody</c>.</summary>
        public string? SignedByKeyId { get; set; }
        public string? SignatureAlgorithm { get; set; }
        public string? PublicKeySpkiBase64 { get; set; }
        public string? ReportSignatureBase64 { get; set; }

        public string ComputeCanonicalPayload()
        {
            var sb = new StringBuilder(1024);
            void Field(string? v)
            {
                if (string.IsNullOrEmpty(v))
                {
                    sb.Append("0:|");
                }
                else
                {
                    sb.Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v).Append('|');
                }
            }

            void Num(long n) => Field(n.ToString(CultureInfo.InvariantCulture));
            void NullableNum(long? n) => Field(n.HasValue ? n.Value.ToString(CultureInfo.InvariantCulture) : "-");
            void Bool(bool b) => Field(b ? "1" : "0");
            void NullableBool(bool? b) => Field(b.HasValue ? (b.Value ? "1" : "0") : "-");
            void Ts(DateTimeOffset dt) => Field(dt.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

            Field("tum-worm-dr-drill-report/v1");
            Num(SchemaVersion);
            Field(DrillId);
            Ts(ExecutedAtUtc);
            Ts(CompletedAtUtc);
            Field(ArchiveId);
            Field(TenantId);
            Field(ToolVersion);
            Bool(Passed);
            Bool(ManifestValid);
            NullableBool(ManifestSignatureVerified);
            NullableBool(ManifestEmbeddedSignatureValid);
            NullableBool(ManifestTrustedSignerVerified);
            Bool(AllFileHashesValid);
            Bool(MerkleChainValid);
            Bool(SequenceContinuous);
            Num(ExpectedSegmentCount);
            Num(RestoredSegmentCount);
            Num(VerifiedSegmentCount);
            Num(MissingSegmentCount);
            Num(TamperedCount);
            Num(GapCount);
            Num(ExpectedRecordCount);
            Num(VerifiedRecordCount);
            Num(ExpectedFirstRecordSeq);
            Num(ExpectedLastRecordSeq);
            Num(VerifiedFirstRecordSeq);
            Num(VerifiedLastRecordSeq);
            Field(ExpectedChainHeadHash);
            Field(RecomputedChainHeadHash);
            Field(ExpectedMerkleRoot);
            Field(RecomputedMerkleRoot);
            Field(Summary);

            var segs = SegmentResults ?? new List<WormDrDrillSegmentResult>();
            Num(segs.Count);
            foreach (var s in segs)
            {
                Field(s.FileName);
                Bool(s.Restored);
                Bool(s.Missing);
                Bool(s.SizeMatched);
                Bool(s.HashMatched);
                Bool(s.ChainValid);
                Num(s.ExpectedSizeBytes);
                NullableNum(s.ActualSizeBytes);
                Field(s.ExpectedSha256);
                Field(s.ActualSha256);
                Num(s.ExpectedRecordCount);
                Num(s.VerifiedRecordCount);
                Num(s.FirstRecordSeq);
                Num(s.LastRecordSeq);
            }

            var findings = Findings ?? new List<WormDrDrillFinding>();
            Num(findings.Count);
            foreach (var f in findings)
            {
                Field(f.Code);
                Field(f.Severity);
                Field(f.FileName);
                NullableNum(f.ByteOffset);
                NullableNum(f.LineNumber);
                NullableNum(f.SequenceNumber);
                Field(f.Message);
            }

            if (!TailSealed)
            {
                // Only written for an unsealed tail, so every other report keeps its original digest.
                Field("tail-unsealed");
            }

            if (OmittedFindingCount > 0)
            {
                // Only written when findings were dropped, so reports without omissions keep their original digest.
                Field("omitted-findings");
                Num(OmittedFindingCount);
            }

            return sb.ToString();
        }

        /// <summary>
        /// Set by the API service on the returned copy only (never written to the signed report file, never part of the
        /// digest) when the drill outcome could not be appended to the audit ledger.
        /// </summary>
        public string? AuditRecordingError { get; set; }

        public string ComputeReportSha256()
        {
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(ComputeCanonicalPayload()));
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        public bool VerifyReportSha256()
            => OmittedFindingCount >= 0 // the canonical payload leaves non-positive counts out, so a negative one must not verify
               && SegmentResults != null && SegmentResults.TrueForAll(static s => s != null)
               && Findings != null && Findings.TrueForAll(static f => f != null)
               && !string.IsNullOrWhiteSpace(ReportSha256)
               && string.Equals(ReportSha256, ComputeReportSha256(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Outcome of evaluating and purging expired live WORM segments under the retention lifecycle.
    /// </summary>
    public sealed class WormRetentionPurgeResult
    {
        public bool Succeeded { get; set; }
        public bool DryRun { get; set; }
        public bool RequireArchiveBeforePurge { get; set; }
        public int WormRetentionDays { get; set; }
        public int EvaluatedSegmentCount { get; set; }
        public List<string> PurgedSegments { get; set; } = new();
        public List<string> RefusedUnarchivedSegments { get; set; } = new();
        public List<string> SkippedFrozenSegments { get; set; } = new();
        public List<string> SkippedInRetentionSegments { get; set; } = new();
        public List<string> DeferredForContinuitySegments { get; set; } = new();
        public List<string> Errors { get; set; } = new();
        public string Message { get; set; } = string.Empty;

        /// <summary>
        /// Set when the purge ran but its outcome could not be appended to the audit ledger: the purged segments above
        /// are still what was deleted, and the audit gap needs operator follow-up.
        /// </summary>
        public string? AuditRecordingError { get; set; }
    }

    /// <summary>
    /// Trusted cryptographic boundary persisted atomically before deleting a contiguous prefix of expired
    /// live WORM segments. Allows live verification, sealing, and cold archiving to resume cleanly from the
    /// purged boundary without resetting sequence numbers, and stores the immediately preceding boundary for
    /// crash recovery if power fails between anchor persistence and file unlink.
    /// </summary>
    public sealed class WormRetentionAnchor
    {
        public const int CurrentSchemaVersion = 1;
        public const string AnchorFileName = ".retention-anchor.json";

        public int SchemaVersion { get; set; } = CurrentSchemaVersion;
        public string LastPurgedFileName { get; set; } = string.Empty;
        public string LastPurgedSegmentDateUtc { get; set; } = string.Empty;
        public string PreviousEntryHash { get; set; } = string.Empty;
        public string RollingMerkleRoot { get; set; } = string.Empty;
        public long PurgedEntryCount { get; set; }
        public bool KeyedSeen { get; set; }
        public string PriorPreviousEntryHash { get; set; } = string.Empty;
        public string PriorRollingMerkleRoot { get; set; } = string.Empty;
        public long PriorPurgedEntryCount { get; set; }
        public bool PriorKeyedSeen { get; set; }
        public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
        public string IntegrityAlgorithm { get; set; } = "sha256";
        public string AnchorIntegrityHash { get; set; } = string.Empty;

        public string ComputeCanonicalPayload()
        {
            var sb = new StringBuilder(512);
            void Field(string? v)
            {
                if (string.IsNullOrEmpty(v))
                {
                    sb.Append("0:|");
                }
                else
                {
                    sb.Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v).Append('|');
                }
            }

            void Num(long n) => Field(n.ToString(CultureInfo.InvariantCulture));
            void Bool(bool b) => Field(b ? "1" : "0");

            Field("tum-worm-retention-anchor/v1");
            Num(SchemaVersion);
            Field(LastPurgedFileName);
            Field(LastPurgedSegmentDateUtc);
            Field(PreviousEntryHash);
            Field(RollingMerkleRoot);
            Num(PurgedEntryCount);
            Bool(KeyedSeen);
            Field(PriorPreviousEntryHash);
            Field(PriorRollingMerkleRoot);
            Num(PriorPurgedEntryCount);
            Bool(PriorKeyedSeen);
            Field(UpdatedAtUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            Field(IntegrityAlgorithm);
            return sb.ToString();
        }

        public string ComputeIntegrityHash(byte[]? hmacKey)
        {
            byte[] payloadBytes = Encoding.UTF8.GetBytes(ComputeCanonicalPayload());
            byte[] digest = hmacKey is { Length: > 0 }
                ? HMACSHA256.HashData(hmacKey, payloadBytes)
                : SHA256.HashData(payloadBytes);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        public bool VerifyIntegrity(byte[]? hmacKey)
        {
            if (SchemaVersion != CurrentSchemaVersion ||
                string.IsNullOrWhiteSpace(AnchorIntegrityHash) ||
                string.IsNullOrWhiteSpace(LastPurgedFileName) ||
                string.IsNullOrWhiteSpace(PreviousEntryHash) ||
                string.IsNullOrWhiteSpace(RollingMerkleRoot) ||
                string.IsNullOrWhiteSpace(PriorPreviousEntryHash) ||
                string.IsNullOrWhiteSpace(PriorRollingMerkleRoot) ||
                PurgedEntryCount < 0 ||
                PriorPurgedEntryCount < 0 ||
                PriorPurgedEntryCount > PurgedEntryCount)
            {
                return false;
            }

            bool keyed = hmacKey is { Length: > 0 };
            string expectedAlgo = keyed ? "hmac-sha256" : "sha256";
            if (!string.Equals(IntegrityAlgorithm, expectedAlgo, StringComparison.Ordinal))
            {
                return false;
            }

            string expected = ComputeIntegrityHash(hmacKey);
            byte[] actualBytes = Encoding.ASCII.GetBytes(AnchorIntegrityHash.ToLowerInvariant());
            byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);
            return actualBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
    }

    /// <summary>
    /// HMAC-authenticated migration boundary recording the exact unkeyed legacy prefix length and chain state
    /// at which keyed (v3) ledger hashing became mandatory. Prevents a storage writer without the HMAC key
    /// from downgrading the entire ledger to unkeyed v2 entries.
    /// </summary>
    public sealed class WormKeyBoundary
    {
        public const int CurrentSchemaVersion = 1;
        public const string BoundaryFileName = ".key-boundary.json";

        public int SchemaVersion { get; set; } = CurrentSchemaVersion;
        public long LegacyEntryCount { get; set; }
        public string LegacyLastBlockHash { get; set; } = string.Empty;
        public string LegacyMerkleRoot { get; set; } = string.Empty;
        public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
        public string HmacHex { get; set; } = string.Empty;

        public string ComputeCanonicalPayload()
        {
            return string.Join("|",
                "tum-worm-key-boundary/v1",
                SchemaVersion.ToString(CultureInfo.InvariantCulture),
                LegacyEntryCount.ToString(CultureInfo.InvariantCulture),
                LegacyLastBlockHash.Length.ToString(CultureInfo.InvariantCulture) + ":" + LegacyLastBlockHash,
                LegacyMerkleRoot.Length.ToString(CultureInfo.InvariantCulture) + ":" + LegacyMerkleRoot,
                CreatedAtUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        }

        public string ComputeHmacHex(byte[] hmacKey)
        {
            ArgumentNullException.ThrowIfNull(hmacKey);
            byte[] payloadBytes = Encoding.UTF8.GetBytes(ComputeCanonicalPayload());
            byte[] digest = HMACSHA256.HashData(hmacKey, payloadBytes);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        public bool VerifyHmac(byte[] hmacKey)
        {
            if (hmacKey is not { Length: > 0 } ||
                SchemaVersion != CurrentSchemaVersion ||
                LegacyEntryCount < 0 ||
                string.IsNullOrWhiteSpace(LegacyLastBlockHash) ||
                string.IsNullOrWhiteSpace(LegacyMerkleRoot) ||
                string.IsNullOrWhiteSpace(HmacHex))
            {
                return false;
            }

            string expected = ComputeHmacHex(hmacKey);
            byte[] actualBytes = Encoding.ASCII.GetBytes(HmacHex.ToLowerInvariant());
            byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);
            return actualBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
    }

    /// <summary>
    /// Optional cryptographic signature bundle produced by a key custody provider for manifests and DR drill reports.
    /// </summary>
    public sealed record WormArtifactSignature(
        string KeyId,
        string Algorithm,
        string PublicKeySpkiBase64,
        string SignatureBase64);
}
