// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Disaster-recovery restore-and-verify drill engine for archived WORM ledger bundles.
    /// Restores archived segments into an isolated target directory, verifies manifest integrity, custody signatures
    /// against trusted keys, every segment SHA-256 hash, full SHA-256/HMAC-SHA256 Merkle chain recomputation, and
    /// record count / sequence continuity (0 gaps, 0 tampered, 0 missing), then writes a signed-off JSON report
    /// containing its own SHA-256 hash.
    /// </summary>
    public sealed class WormDrDrillRunner
    {
        public const string DefaultToolVersion = "1.0.0";

        private readonly byte[]? _hmacKey;
        private readonly string _toolVersion;
        private readonly Func<byte[], WormArtifactSignature>? _signReport;
        private readonly List<byte[]> _trustedPublicKeysSpki;
        private readonly bool _requireTrustedManifestSignature;

        public WormDrDrillRunner(
            byte[]? hmacKey = null,
            string toolVersion = DefaultToolVersion,
            Func<byte[], WormArtifactSignature>? signReport = null,
            IReadOnlyCollection<byte[]>? trustedPublicKeysSpki = null,
            bool requireTrustedManifestSignature = false)
        {
            _hmacKey = hmacKey != null ? (byte[])hmacKey.Clone() : null;
            _toolVersion = string.IsNullOrWhiteSpace(toolVersion) ? DefaultToolVersion : toolVersion.Trim();
            _signReport = signReport;
            _trustedPublicKeysSpki = trustedPublicKeysSpki != null
                ? trustedPublicKeysSpki.Where(static k => k is { Length: > 0 }).Select(static k => (byte[])k.Clone()).ToList()
                : new List<byte[]>();
            _requireTrustedManifestSignature = requireTrustedManifestSignature;
        }

        /// <summary>
        /// Executes an isolated DR restore-and-verify drill and writes the signed-off JSON report atomically.
        /// </summary>
        /// <param name="archiveBundleDirectory">The archive bundle (manifest plus segments) to restore from; it is only read.</param>
        /// <param name="restoreDirectory">Isolated directory the segments are restored into; it must not overlap the bundle.</param>
        /// <param name="reportOutputPath">Where the JSON report is written (a default name under the restore directory when omitted).</param>
        /// <param name="expectedTenantId">
        /// When given, the manifest must declare exactly this tenant (a blank manifest tenant means <c>default</c>). A valid
        /// signature only proves what a manifest says, not that the bundle belongs to the caller's tenant, so a bundle
        /// restored into another tenant's archive directory fails before any file is copied. Standalone callers that only
        /// supply a path leave it unset.
        /// </param>
        /// <param name="expectedArchiveId">When given, the manifest must declare exactly this archive identifier.</param>
        /// <param name="cancellationToken">Cancels the drill.</param>
        public async Task<WormDrDrillReport> RunDrillAsync(
            string archiveBundleDirectory,
            string restoreDirectory,
            string? reportOutputPath = null,
            string? expectedTenantId = null,
            string? expectedArchiveId = null,
            CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(archiveBundleDirectory))
            {
                throw new ArgumentException("Archive bundle directory is required.", nameof(archiveBundleDirectory));
            }

            if (string.IsNullOrWhiteSpace(restoreDirectory))
            {
                throw new ArgumentException("Isolated restore directory is required.", nameof(restoreDirectory));
            }

            string fullArchiveDir = Path.GetFullPath(archiveBundleDirectory);
            string fullRestoreDir = Path.GetFullPath(restoreDirectory);

            if (DirectoryWormArchiveTarget.IsSameOrInside(fullRestoreDir, fullArchiveDir) ||
                DirectoryWormArchiveTarget.IsSameOrInside(fullArchiveDir, fullRestoreDir))
            {
                throw new ArgumentException("Restore directory must be isolated from (and not overlap with) the archive directory.");
            }

            string resolvedReportPath = string.IsNullOrWhiteSpace(reportOutputPath)
                ? DirectoryWormArchiveTarget.ResolveContainedPath(fullRestoreDir, WormDrDrillReport.DefaultReportFileName)
                : Path.GetFullPath(reportOutputPath);

            ValidateReportDestination(resolvedReportPath, fullArchiveDir, fullRestoreDir);

            if (Directory.Exists(fullRestoreDir) && Directory.EnumerateFileSystemEntries(fullRestoreDir).Any())
            {
                throw new InvalidOperationException($"Restore target directory '{fullRestoreDir}' must be empty for an isolated DR drill.");
            }

            Directory.CreateDirectory(fullRestoreDir);

            DateTimeOffset startedUtc = DateTimeOffset.UtcNow;
            string drillId = FormattableString.Invariant($"dr-drill-{startedUtc:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..8]}");

            var report = new WormDrDrillReport
            {
                SchemaVersion = WormDrDrillReport.CurrentSchemaVersion,
                DrillId = drillId,
                ExecutedAtUtc = startedUtc,
                ToolVersion = _toolVersion,
                ArchiveId = Path.GetFileName(Path.TrimEndingDirectorySeparator(fullArchiveDir))
            };

            if (!Directory.Exists(fullArchiveDir))
            {
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "ARCHIVE_DIRECTORY_MISSING",
                    Severity = "Critical",
                    Message = $"Archive directory '{fullArchiveDir}' does not exist."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            string manifestPath = Path.Combine(fullArchiveDir, WormArchiveManifest.ManifestFileName);
            if (!File.Exists(manifestPath))
            {
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_MISSING",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = "Archive manifest file 'archive-manifest.json' is missing."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            if (!DirectoryWormArchiveTarget.IsResolvedInside(manifestPath, fullArchiveDir))
            {
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_PATH_INVALID",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = "Archive manifest is a filesystem link that leaves the archive bundle directory."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            WormArchiveManifest? manifest;
            try
            {
                byte[] manifestBytes = await File.ReadAllBytesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
                manifest = JsonSerializer.Deserialize(manifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest);
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_INVALID_JSON",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    ByteOffset = ex is JsonException jex ? jex.BytePositionInLine : null,
                    Message = $"Archive manifest could not be parsed: {ex.Message}"
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            if (manifest == null || manifest.SchemaVersion != WormArchiveManifest.CurrentSchemaVersion)
            {
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_INVALID_SCHEMA",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = $"Archive manifest schema version '{manifest?.SchemaVersion}' is unsupported."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            // Describes the bundle as it is, whichever validation below then fails the drill.
            report.TailSealed = manifest.TailSealed;

            // Validate segment items before canonicalization, signature checks, or restore loops.
            if (!manifest.HasNonNullSegments())
            {
                report.ManifestValid = false;
                report.AllFileHashesValid = false;
                report.MerkleChainValid = false;
                report.SequenceContinuous = false;
                report.TamperedCount++;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_INVALID_SCHEMA",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = "Archive manifest contains a null Segments collection or null segment element."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            report.ArchiveId = string.IsNullOrWhiteSpace(manifest.ArchiveId) ? report.ArchiveId : manifest.ArchiveId;
            report.TenantId = string.IsNullOrWhiteSpace(manifest.TenantId) ? "default" : manifest.TenantId;

            if ((expectedTenantId != null && !string.Equals(report.TenantId, NormalizeTenant(expectedTenantId), StringComparison.Ordinal)) ||
                (expectedArchiveId != null && !string.Equals(manifest.ArchiveId, expectedArchiveId, StringComparison.Ordinal)))
            {
                report.ManifestValid = false;
                report.AllFileHashesValid = false;
                report.MerkleChainValid = false;
                report.SequenceContinuous = false;
                report.TamperedCount++;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_IDENTITY_MISMATCH",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = $"Archive manifest declares tenant '{report.TenantId}' and archive '{manifest.ArchiveId}', which is not the requested tenant '{expectedTenantId ?? report.TenantId}' and archive '{expectedArchiveId ?? manifest.ArchiveId}'."
                });
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }
            report.ExpectedSegmentCount = manifest.Segments.Count;
            report.ExpectedRecordCount = manifest.TotalRecordCount;
            report.ExpectedFirstRecordSeq = manifest.FirstRecordSeq;
            report.ExpectedLastRecordSeq = manifest.LastRecordSeq;
            report.ExpectedChainHeadHash = manifest.ChainHeadHash;
            report.ExpectedMerkleRoot = manifest.MerkleRoot;

            bool manifestValid = true;
            if (!manifest.VerifyManifestSha256())
            {
                manifestValid = false;
                report.TamperedCount++;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_TAMPERED",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    ByteOffset = 0,
                    Message = "Archive manifest SHA-256 digest does not match its recomputed canonical payload."
                });
            }

            VerifyManifestSignature(manifest, report, ref manifestValid);

            // Reject invalid record counts or sequence bounds before copying any files.
            if (!ValidateManifestCountsAndBounds(manifest, report))
            {
                manifestValid = false;
                report.ManifestValid = false;
                report.AllFileHashesValid = false;
                report.MerkleChainValid = false;
                report.SequenceContinuous = false;
                return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
            }

            report.ManifestValid = manifestValid;

            var segments = manifest.Segments;
            var declaredFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool allFileHashesValid = true;
            bool merkleChainValid = true;
            bool sequenceContinuous = true;

            if (segments.Count == 0)
            {
                allFileHashesValid = false;
                merkleChainValid = false;
                sequenceContinuous = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_EMPTY",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = "Archive manifest declares zero segments."
                });
            }

            // Check segment ordering and declared names before restoration.
            string resolvedReportCanonical = DirectoryWormArchiveTarget.ResolveFilesystemPath(resolvedReportPath);
            var pathCmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

            for (int i = 0; i < segments.Count; i++)
            {
                var seg = segments[i];
                if (!LedgerFileOrder.IsSafeSegmentFileName(seg.FileName))
                {
                    allFileHashesValid = false;
                    merkleChainValid = false;
                    report.TamperedCount++;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_PATH_INVALID",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        Message = $"Manifest references unsafe or path-traversing segment file name '{seg.FileName}'."
                    });
                    continue;
                }

                string candidateRestored = DirectoryWormArchiveTarget.ResolveFilesystemPath(
                    DirectoryWormArchiveTarget.ResolveContainedPath(fullRestoreDir, seg.FileName));
                if (string.Equals(resolvedReportCanonical, candidateRestored, pathCmp))
                {
                    throw new ArgumentException($"Report output path '{resolvedReportPath}' collides with restored segment '{seg.FileName}'.");
                }

                if (!declaredFileNames.Add(seg.FileName))
                {
                    merkleChainValid = false;
                    sequenceContinuous = false;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_DUPLICATE",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        Message = $"Manifest lists duplicate segment '{seg.FileName}'."
                    });
                }

                if (i > 0 && LedgerFileOrder.IsSafeSegmentFileName(segments[i - 1].FileName))
                {
                    if (LedgerFileOrder.Comparer.Compare(segments[i - 1].FileName, seg.FileName) >= 0)
                    {
                        merkleChainValid = false;
                        sequenceContinuous = false;
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_ORDER_INVALID",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            Message = $"Segment '{seg.FileName}' is out of Gregorian UTC chain order after '{segments[i - 1].FileName}'."
                        });
                    }
                }
            }

            // Flag unexpected ledger segment files planted inside the archive bundle directory.
            foreach (string diskFile in Directory.GetFiles(fullArchiveDir, LedgerFileReader.FilePattern))
            {
                string diskName = Path.GetFileName(diskFile);
                if (!declaredFileNames.Contains(diskName))
                {
                    allFileHashesValid = false;
                    report.TamperedCount++;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "UNEXPECTED_SEGMENT_FILE",
                        Severity = "Critical",
                        FileName = diskName,
                        ByteOffset = 0,
                        Message = $"Archive directory contains undeclared ledger segment '{diskName}'."
                    });
                }
            }

            string expectedPrev = string.IsNullOrWhiteSpace(manifest.InitialPreviousEntryHash)
                ? TamperProofLogChain.GenesisHash
                : manifest.InitialPreviousEntryHash;
            string rollingMerkle = string.IsNullOrWhiteSpace(manifest.InitialMerkleRoot)
                ? TamperProofLogChain.GenesisHash
                : manifest.InitialMerkleRoot;
            long currentSeq = manifest.TotalRecordCount > 0 && manifest.FirstRecordSeq > 0
                ? manifest.FirstRecordSeq - 1
                : 0;
            bool keyedSeen = false;
            // Invariant: integrity and continuity are judged on different records. Integrity (the verified count and the
            // verified sequence bounds the report publishes) counts only records that passed every check; continuity (gaps,
            // sequence range) counts the records that are present and parse, so a record that fails a hash, link or
            // Merkle check is a tamper finding and never also a missing one.
            long verifiedFirstSeq = 0;
            long verifiedLastSeq = 0;
            long totalVerifiedRecords = 0;
            long observedFirstSeq = 0;
            long observedLastSeq = 0;
            long totalObservedRecords = 0;
            var restoredFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var seg in segments)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var segResult = new WormDrDrillSegmentResult
                {
                    FileName = seg.FileName,
                    ExpectedSizeBytes = seg.SizeBytes,
                    ExpectedSha256 = seg.Sha256,
                    ExpectedRecordCount = seg.RecordCount,
                    FirstRecordSeq = seg.FirstRecordSeq,
                    LastRecordSeq = seg.LastRecordSeq
                };
                report.SegmentResults.Add(segResult);

                if (!LedgerFileOrder.IsSafeSegmentFileName(seg.FileName))
                {
                    continue;
                }

                // Skip duplicate segment entries before copying so no-overwrite move cannot throw.
                if (!restoredFileNames.Add(seg.FileName))
                {
                    segResult.ChainValid = false;
                    continue;
                }

                string sourceSegPath = DirectoryWormArchiveTarget.ResolveContainedPath(fullArchiveDir, seg.FileName);
                if (!File.Exists(sourceSegPath))
                {
                    segResult.Missing = true;
                    allFileHashesValid = false;
                    merkleChainValid = false;
                    sequenceContinuous = false;
                    report.MissingSegmentCount++;
                    report.GapCount = SafeAddGap(report.GapCount, Math.Max(1L, seg.RecordCount));
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_MISSING",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        SequenceNumber = seg.FirstRecordSeq > 0 ? seg.FirstRecordSeq : null,
                        Message = $"Archived segment '{seg.FileName}' is missing from the archive directory."
                    });
                    continue;
                }

                if (!DirectoryWormArchiveTarget.IsResolvedInside(sourceSegPath, fullArchiveDir))
                {
                    allFileHashesValid = false;
                    merkleChainValid = false;
                    sequenceContinuous = false;
                    segResult.ChainValid = false;
                    report.TamperedCount++;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_PATH_INVALID",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        Message = $"Archived segment '{seg.FileName}' is a filesystem link that leaves the archive bundle directory."
                    });
                    continue;
                }

                string restoredPath = DirectoryWormArchiveTarget.ResolveContainedPath(fullRestoreDir, seg.FileName);
                string restoredSha256;
                long restoredSize;
                SegmentScanOutcome scan;

                try
                {
                    // Restore segment into isolated target directory without mutating the archive source.
                    restoredSha256 = await DirectoryWormArchiveTarget
                        .CopySegmentDurablyAndHashAsync(sourceSegPath, restoredPath, cancellationToken)
                        .ConfigureAwait(false);
                    restoredSize = new FileInfo(restoredPath).Length;

                    segResult.Restored = true;
                    segResult.ActualSizeBytes = restoredSize;
                    segResult.ActualSha256 = restoredSha256;
                    segResult.SizeMatched = restoredSize == seg.SizeBytes;
                    segResult.HashMatched = string.Equals(restoredSha256, seg.Sha256, StringComparison.OrdinalIgnoreCase);
                    report.RestoredSegmentCount++;

                    if (!segResult.SizeMatched)
                    {
                        allFileHashesValid = false;
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_SIZE_MISMATCH",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            ByteOffset = Math.Min(restoredSize, seg.SizeBytes),
                            Message = $"Segment '{seg.FileName}' size mismatch: expected {seg.SizeBytes} bytes, found {restoredSize} bytes."
                        });
                    }

                    if (!segResult.HashMatched)
                    {
                        allFileHashesValid = false;
                    }

                    // Scan every line of the restored file tracking exact 0-based byte offsets.
                    scan = await VerifyRestoredSegmentAsync(
                        restoredPath,
                        seg,
                        expectedPrev,
                        rollingMerkle,
                        currentSeq,
                        keyedSeen,
                        Math.Max(0, WormDrDrillReport.MaxRetainedFindings - report.Findings.Count),
                        failFast: false,
                        hasher: null,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    allFileHashesValid = false;
                    merkleChainValid = false;
                    sequenceContinuous = false;
                    segResult.ChainValid = false;

                    if (ex is FileNotFoundException && !segResult.Restored)
                    {
                        segResult.Missing = true;
                        report.MissingSegmentCount++;
                        report.GapCount = SafeAddGap(report.GapCount, Math.Max(1L, seg.RecordCount));
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_MISSING",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            SequenceNumber = seg.FirstRecordSeq > 0 ? seg.FirstRecordSeq : null,
                            Message = $"Archived segment '{seg.FileName}' disappeared before restore completed: {ex.Message}"
                        });
                    }
                    else
                    {
                        report.TamperedCount++;
                        report.GapCount = SafeAddGap(report.GapCount, Math.Max(1L, seg.RecordCount));
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_RESTORE_IO_ERROR",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            SequenceNumber = seg.FirstRecordSeq > 0 ? seg.FirstRecordSeq : null,
                            Message = $"Failed to copy or read segment '{seg.FileName}' during DR drill: {ex.Message}"
                        });
                    }

                    continue;
                }

                expectedPrev = scan.LastHash;
                rollingMerkle = scan.RollingMerkle;
                currentSeq = scan.CurrentSeq;
                keyedSeen = scan.KeyedSeen;
                segResult.VerifiedRecordCount = scan.VerifiedRecords;
                segResult.ChainValid = scan.ChainValid;
                totalVerifiedRecords += scan.VerifiedRecords;
                totalObservedRecords += scan.ObservedRecords;

                if (scan.VerifiedRecords > 0)
                {
                    if (verifiedFirstSeq == 0)
                    {
                        verifiedFirstSeq = scan.FirstSeqVerified;
                    }

                    verifiedLastSeq = scan.LastSeqVerified;
                }

                if (scan.ObservedRecords > 0)
                {
                    if (observedFirstSeq == 0)
                    {
                        observedFirstSeq = scan.FirstSeqObserved;
                    }

                    observedLastSeq = scan.LastSeqObserved;
                }

                foreach (var scanFinding in scan.Findings)
                {
                    AddFinding(report, scanFinding);
                }

                report.OmittedFindingCount = SafeAddGap(report.OmittedFindingCount, scan.OmittedFindings);
                report.TamperedCount += scan.TamperedRecords;

                if (!scan.ChainValid)
                {
                    merkleChainValid = false;
                }

                if (scan.ObservedRecords != seg.RecordCount)
                {
                    sequenceContinuous = false;
                    if (scan.ObservedRecords < seg.RecordCount)
                    {
                        // Only absent records are gaps; extra records fail the count check without any being missing.
                        report.GapCount = SafeAddGap(report.GapCount, seg.RecordCount - scan.ObservedRecords);
                    }

                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "RECORD_COUNT_MISMATCH",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        SequenceNumber = seg.FirstRecordSeq > 0 ? seg.FirstRecordSeq : null,
                        Message = $"Segment '{seg.FileName}' expected {seg.RecordCount} record(s), found {scan.ObservedRecords} record(s)."
                    });
                }

                bool segSequenceMatched = true;
                if (seg.RecordCount > 0 && scan.ObservedRecords > 0 &&
                    (scan.FirstSeqObserved != seg.FirstRecordSeq || scan.LastSeqObserved != seg.LastRecordSeq))
                {
                    segSequenceMatched = false;
                    sequenceContinuous = false;
                    segResult.ChainValid = false;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_SEQUENCE_MISMATCH",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        SequenceNumber = seg.FirstRecordSeq,
                        Message = $"Segment '{seg.FileName}' declared sequence range [{seg.FirstRecordSeq}..{seg.LastRecordSeq}] does not match observed [{scan.FirstSeqObserved}..{scan.LastSeqObserved}]."
                    });
                }

                if (seg.RecordCount > 0 && segResult.VerifiedRecordCount > 0)
                {
                    if (!string.Equals(scan.LastHash, seg.LastEntryHash, StringComparison.Ordinal))
                    {
                        merkleChainValid = false;
                        segResult.ChainValid = false;
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_HEAD_MISMATCH",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            ByteOffset = scan.LastRecordByteOffset,
                            Message = $"Segment '{seg.FileName}' final entry hash '{scan.LastHash}' does not match manifest '{seg.LastEntryHash}'."
                        });
                    }

                    if (!string.Equals(scan.RollingMerkle, seg.MerkleRoot, StringComparison.Ordinal))
                    {
                        merkleChainValid = false;
                        segResult.ChainValid = false;
                        AddFinding(report, new WormDrDrillFinding
                        {
                            Code = "SEGMENT_MERKLE_MISMATCH",
                            Severity = "Critical",
                            FileName = seg.FileName,
                            ByteOffset = scan.LastRecordByteOffset,
                            Message = $"Segment '{seg.FileName}' final Merkle root '{scan.RollingMerkle}' does not match manifest '{seg.MerkleRoot}'."
                        });
                    }
                }

                if (!segResult.HashMatched)
                {
                    // Ensure SHA-256 mismatch is always reported with file + offset even if a non-hashed byte (e.g. whitespace) was altered.
                    long reportedOffset = scan.FirstFailureByteOffset ?? (segResult.SizeMatched ? 0L : Math.Min(restoredSize, seg.SizeBytes));
                    if (scan.TamperedRecords == 0)
                    {
                        report.TamperedCount++;
                    }

                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "SEGMENT_HASH_MISMATCH",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        ByteOffset = reportedOffset,
                        Message = $"Segment '{seg.FileName}' SHA-256 mismatch at/near offset {reportedOffset}: expected {seg.Sha256}, actual {restoredSha256}."
                    });
                }

                if (segResult.SizeMatched && segResult.HashMatched && segResult.ChainValid && segSequenceMatched && scan.VerifiedRecords == seg.RecordCount)
                {
                    report.VerifiedSegmentCount++;
                }
            }

            report.VerifiedRecordCount = totalVerifiedRecords;
            report.VerifiedFirstRecordSeq = verifiedFirstSeq;
            report.VerifiedLastRecordSeq = verifiedLastSeq;
            report.RecomputedChainHeadHash = expectedPrev;
            report.RecomputedMerkleRoot = rollingMerkle;

            if (totalObservedRecords != manifest.TotalRecordCount)
            {
                sequenceContinuous = false;
                if (report.GapCount == 0 && totalObservedRecords < manifest.TotalRecordCount)
                {
                    report.GapCount = SafeAbsDiff(manifest.TotalRecordCount, totalObservedRecords);
                }

                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "TOTAL_RECORD_COUNT_MISMATCH",
                    Severity = "Critical",
                    Message = $"Total records found ({totalObservedRecords}) does not match manifest total ({manifest.TotalRecordCount})."
                });
            }

            if (manifest.TotalRecordCount > 0 &&
                (observedFirstSeq != manifest.FirstRecordSeq || observedLastSeq != manifest.LastRecordSeq))
            {
                sequenceContinuous = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "SEQUENCE_GAP",
                    Severity = "Critical",
                    SequenceNumber = manifest.FirstRecordSeq,
                    Message = $"Observed sequence range [{observedFirstSeq}..{observedLastSeq}] does not match manifest [{manifest.FirstRecordSeq}..{manifest.LastRecordSeq}]."
                });
            }

            if (!string.Equals(expectedPrev, manifest.ChainHeadHash, StringComparison.Ordinal))
            {
                merkleChainValid = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "CHAIN_HEAD_MISMATCH",
                    Severity = "Critical",
                    Message = $"Recomputed chain head '{expectedPrev}' does not match manifest chain head '{manifest.ChainHeadHash}'."
                });
            }

            if (!string.Equals(rollingMerkle, manifest.MerkleRoot, StringComparison.Ordinal))
            {
                merkleChainValid = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MERKLE_ROOT_MISMATCH",
                    Severity = "Critical",
                    Message = $"Recomputed Merkle root '{rollingMerkle}' does not match manifest Merkle root '{manifest.MerkleRoot}'."
                });
            }

            if (!manifest.TailSealed)
            {
                // The bundle's own bytes can all verify and still end where an attacker cut them: nothing outside the
                // bundle recorded this range's end. That is reported, never certified.
                report.TailSealed = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = WormDrDrillReport.TailUnsealedFindingCode,
                    Severity = "Warning",
                    FileName = manifest.Segments.Count > 0 ? manifest.Segments[^1].FileName : null,
                    Message = "The archived range's tail was never sealed, so no independent witness records where it ends; the bundle is unverified at its end and is not certified."
                });
            }

            report.AllFileHashesValid = allFileHashesValid;
            report.MerkleChainValid = merkleChainValid;
            report.SequenceContinuous = sequenceContinuous;

            return await FinalizeAndWriteReportAsync(report, resolvedReportPath, cancellationToken).ConfigureAwait(false);
        }

        private static void ValidateReportDestination(string resolvedReportPath, string fullArchiveDir, string fullRestoreDir)
        {
            if (DirectoryWormArchiveTarget.IsSameOrInside(resolvedReportPath, fullArchiveDir) ||
                DirectoryWormArchiveTarget.IsSameOrInside(fullArchiveDir, resolvedReportPath))
            {
                throw new ArgumentException("DR drill report path must not reside inside or overlap with the source archive bundle directory.");
            }

            if (Directory.Exists(resolvedReportPath))
            {
                throw new ArgumentException($"DR drill report path '{resolvedReportPath}' refers to an existing directory.");
            }

            if (File.Exists(resolvedReportPath))
            {
                throw new ArgumentException($"DR drill report path '{resolvedReportPath}' already exists; reports never overwrite a file.");
            }

            if (DirectoryWormArchiveTarget.IsSameOrInside(resolvedReportPath, fullRestoreDir) &&
                LedgerFileOrder.IsSafeSegmentFileName(Path.GetFileName(resolvedReportPath)))
            {
                throw new ArgumentException("DR drill report path must not collide with a restored ledger segment filename.");
            }
        }

        private void VerifyManifestSignature(WormArchiveManifest manifest, WormDrDrillReport report, ref bool manifestValid)
        {
            bool hasSignatureFields =
                !string.IsNullOrWhiteSpace(manifest.ManifestSignatureBase64) ||
                !string.IsNullOrWhiteSpace(manifest.PublicKeySpkiBase64);
            bool hasTrustedKeys = _trustedPublicKeysSpki.Count > 0;

            if (!hasSignatureFields)
            {
                if (_requireTrustedManifestSignature)
                {
                    report.ManifestEmbeddedSignatureValid = false;
                    report.ManifestTrustedSignerVerified = false;
                    report.ManifestSignatureVerified = false;
                    manifestValid = false;
                    report.TamperedCount++;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "MANIFEST_SIGNATURE_MISSING",
                        Severity = "Critical",
                        FileName = WormArchiveManifest.ManifestFileName,
                        ByteOffset = 0,
                        Message = "Archive manifest is unsigned, but DR drill policy requires a trusted custody signature."
                    });
                }

                return;
            }

            string canonicalPayload = manifest.ComputeCanonicalPayload();
            bool embeddedOk = VerifyEmbeddedEcdsaSignature(
                canonicalPayload,
                manifest.PublicKeySpkiBase64,
                manifest.ManifestSignatureBase64,
                manifest.SignatureAlgorithm);
            report.ManifestEmbeddedSignatureValid = embeddedOk;

            if (!embeddedOk)
            {
                report.ManifestSignatureVerified = false;
                report.ManifestTrustedSignerVerified = hasTrustedKeys || _requireTrustedManifestSignature ? false : null;
                manifestValid = false;
                report.TamperedCount++;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_SIGNATURE_INVALID",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    ByteOffset = 0,
                    Message = "Archive manifest ECDSA signature failed verification."
                });
                return;
            }

            if (hasTrustedKeys)
            {
                bool trustedOk = VerifyAgainstTrustedKeys(
                    canonicalPayload,
                    manifest.PublicKeySpkiBase64,
                    manifest.ManifestSignatureBase64,
                    manifest.SignatureAlgorithm,
                    _trustedPublicKeysSpki);

                report.ManifestTrustedSignerVerified = trustedOk;
                report.ManifestSignatureVerified = trustedOk;
                if (!trustedOk)
                {
                    manifestValid = false;
                    report.TamperedCount++;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "MANIFEST_SIGNER_UNTRUSTED",
                        Severity = "Critical",
                        FileName = WormArchiveManifest.ManifestFileName,
                        ByteOffset = 0,
                        Message = "Archive manifest signature verified under its embedded key, but that key is not in the trusted custody key set."
                    });
                }

                return;
            }

            if (_requireTrustedManifestSignature)
            {
                report.ManifestTrustedSignerVerified = false;
                report.ManifestSignatureVerified = false;
                manifestValid = false;
                report.TamperedCount++;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_SIGNER_UNTRUSTED",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    ByteOffset = 0,
                    Message = "DR drill policy requires a trusted custody key, but no trusted custody public keys were configured."
                });
                return;
            }

            // No trusted key set provided and policy allows embedded-key check only.
            report.ManifestTrustedSignerVerified = null;
            report.ManifestSignatureVerified = true;
        }

        private static bool VerifyAgainstTrustedKeys(
            string canonicalPayload,
            string? embeddedSpkiBase64,
            string? signatureBase64,
            string? algorithm,
            IReadOnlyList<byte[]> trustedKeys)
        {
            if (string.IsNullOrWhiteSpace(embeddedSpkiBase64) ||
                string.IsNullOrWhiteSpace(signatureBase64) ||
                !string.Equals(algorithm, "ECDSA-P256-SHA256", StringComparison.Ordinal))
            {
                return false;
            }

            byte[] embeddedSpki;
            byte[] signature;
            try
            {
                embeddedSpki = Convert.FromBase64String(embeddedSpkiBase64);
                signature = Convert.FromBase64String(signatureBase64);
            }
            catch (FormatException)
            {
                return false;
            }

            byte[] payloadBytes = Encoding.UTF8.GetBytes(canonicalPayload);
            foreach (byte[] trustedSpki in trustedKeys)
            {
                if (trustedSpki.Length != embeddedSpki.Length ||
                    !CryptographicOperations.FixedTimeEquals(trustedSpki, embeddedSpki))
                {
                    continue;
                }

                try
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportSubjectPublicKeyInfo(trustedSpki, out _);
                    if (ecdsa.VerifyData(payloadBytes, signature, HashAlgorithmName.SHA256))
                    {
                        return true;
                    }
                }
                catch (CryptographicException)
                {
                    return false;
                }
            }

            return false;
        }

        private static bool ValidateManifestCountsAndBounds(WormArchiveManifest manifest, WormDrDrillReport report)
        {
            bool valid = true;

            if (!WormArchiveManifest.AreSequenceBoundsValid(manifest.TotalRecordCount, manifest.FirstRecordSeq, manifest.LastRecordSeq))
            {
                valid = false;
                AddFinding(report, new WormDrDrillFinding
                {
                    Code = "MANIFEST_INVALID_COUNTS",
                    Severity = "Critical",
                    FileName = WormArchiveManifest.ManifestFileName,
                    Message = $"Manifest declares invalid record count or sequence bounds (total={manifest.TotalRecordCount}, first={manifest.FirstRecordSeq}, last={manifest.LastRecordSeq})."
                });
            }

            foreach (var seg in manifest.Segments)
            {
                if (seg.SizeBytes < 0 || !WormArchiveManifest.AreSequenceBoundsValid(seg.RecordCount, seg.FirstRecordSeq, seg.LastRecordSeq))
                {
                    valid = false;
                    AddFinding(report, new WormDrDrillFinding
                    {
                        Code = "MANIFEST_INVALID_COUNTS",
                        Severity = "Critical",
                        FileName = seg.FileName,
                        Message = $"Segment '{seg.FileName}' declares invalid size, count, or sequence bounds (size={seg.SizeBytes}, count={seg.RecordCount}, first={seg.FirstRecordSeq}, last={seg.LastRecordSeq})."
                    });
                }
            }

            return valid;
        }

        private static string NormalizeTenant(string? tenantId) => string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId;

        /// <summary>Retains a finding while the report is under its cap; past it, only counts it.</summary>
        private static void AddFinding(WormDrDrillReport report, WormDrDrillFinding finding)
        {
            if (report.Findings.Count < WormDrDrillReport.MaxRetainedFindings)
            {
                report.Findings.Add(finding);
            }
            else
            {
                report.OmittedFindingCount = SafeAddGap(report.OmittedFindingCount, 1);
            }
        }

        private static long SafeAbsDiff(long a, long b)
        {
            ulong diff = a >= b
                ? (ulong)a - (ulong)b
                : (ulong)b - (ulong)a;
            return diff >= (ulong)long.MaxValue ? long.MaxValue : (long)diff;
        }

        private static long SafeAddGap(long current, long delta)
        {
            if (delta <= 0)
            {
                return current;
            }

            if (current >= long.MaxValue - delta)
            {
                return long.MaxValue;
            }

            return current + delta;
        }

        private sealed class SegmentScanOutcome
        {
            public string LastHash { get; set; } = string.Empty;
            public string RollingMerkle { get; set; } = string.Empty;
            public long CurrentSeq { get; set; }
            public bool KeyedSeen { get; set; }
            public long VerifiedRecords { get; set; }
            public long ObservedRecords { get; set; }
            public long FirstSeqObserved { get; set; }
            public long LastSeqObserved { get; set; }
            public long FirstSeqVerified { get; set; }
            public long LastSeqVerified { get; set; }
            public long? FirstFailureByteOffset { get; set; }
            public long? LastRecordByteOffset { get; set; }
            public int TamperedRecords { get; set; }
            public bool ChainValid { get; set; } = true;
            public bool SequenceExhausted { get; set; }
            public List<WormDrDrillFinding> Findings { get; } = new();

            /// <summary>How many findings this scan may still retain; the rest are only counted.</summary>
            public int FindingBudget { get; set; } = WormDrDrillReport.MaxRetainedFindings;
            public long OmittedFindings { get; set; }

            /// <summary>Read-only evidence checks need only the verdict: stop at the first defect.</summary>
            public bool FailFast { get; set; }
            public bool Aborted { get; set; }
            public long BytesRead { get; set; }

            public void AddFinding(WormDrDrillFinding finding)
            {
                if (Findings.Count < FindingBudget)
                {
                    Findings.Add(finding);
                }
                else
                {
                    OmittedFindings = SafeAddGap(OmittedFindings, 1);
                }

                Aborted |= FailFast;
            }
        }

        private async Task<SegmentScanOutcome> VerifyRestoredSegmentAsync(
            string restoredPath,
            WormArchiveSegmentManifest expectedSegment,
            string initialPrevHash,
            string initialMerkleRoot,
            long initialSeq,
            bool initialKeyedSeen,
            int findingBudget,
            bool failFast,
            IncrementalHash? hasher,
            CancellationToken cancellationToken)
        {
            var outcome = new SegmentScanOutcome
            {
                LastHash = initialPrevHash,
                RollingMerkle = initialMerkleRoot,
                CurrentSeq = initialSeq,
                KeyedSeen = initialKeyedSeen,
                FindingBudget = findingBudget,
                FailFast = failFast
            };

            // Read raw bytes tracking exact 0-based byte offset of every line in the restored file.
            await using var fs = new FileStream(restoredPath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var lineBuffer = new MemoryStream(4096);
            var chunk = new byte[64 * 1024];
            long fileOffset = 0;
            long lineStartOffset = 0;
            int lineNumber = 0;

            int read;
            while ((read = await fs.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            {
                hasher?.AppendData(chunk, 0, read);
                int start = 0;
                for (int i = 0; i < read; i++)
                {
                    if (chunk[i] != (byte)'\n')
                    {
                        continue;
                    }

                    await lineBuffer.WriteAsync(chunk.AsMemory(start, i - start), cancellationToken).ConfigureAwait(false);
                    lineNumber++;
                    VerifySingleLine(lineBuffer.GetBuffer(), (int)lineBuffer.Length, lineStartOffset, lineNumber, expectedSegment.FileName, outcome);
                    if (outcome.Aborted)
                    {
                        return outcome;
                    }

                    lineBuffer.SetLength(0);

                    long consumedEnd = fileOffset + i + 1;
                    lineStartOffset = consumedEnd;
                    start = i + 1;
                }

                if (start < read)
                {
                    await lineBuffer.WriteAsync(chunk.AsMemory(start, read - start), cancellationToken).ConfigureAwait(false);
                }

                fileOffset += read;
            }

            if (lineBuffer.Length > 0)
            {
                lineNumber++;
                VerifySingleLine(lineBuffer.GetBuffer(), (int)lineBuffer.Length, lineStartOffset, lineNumber, expectedSegment.FileName, outcome);
            }

            outcome.BytesRead = fileOffset;
            return outcome;
        }

        private void VerifySingleLine(
            byte[] buffer,
            int length,
            long lineStartOffset,
            int lineNumber,
            string fileName,
            SegmentScanOutcome outcome)
        {
            if (outcome.SequenceExhausted)
            {
                return;
            }

            ReadOnlySpan<byte> span = buffer.AsSpan(0, length);
            long bomAdjustment = 0;
            if (lineStartOffset == 0 && span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
                bomAdjustment = 3;
            }

            span = span.TrimEnd((byte)'\r');
            if (span.IsEmpty || IsAsciiWhitespace(span))
            {
                return;
            }

            TumLogEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize(span, TumLogJsonSerializerContext.Default.TumLogEntry);
            }
            catch (JsonException ex)
            {
                long exactOffset = lineStartOffset + bomAdjustment + Math.Max(0, ex.BytePositionInLine ?? 0);
                outcome.ChainValid = false;
                outcome.TamperedRecords++;
                outcome.FirstFailureByteOffset ??= exactOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "RECORD_PARSE_ERROR",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = exactOffset,
                    LineNumber = lineNumber,
                    Message = $"Corrupt or tampered JSON record in '{fileName}' at byte offset {exactOffset} (line {lineNumber}): {ex.Message}"
                });
                return;
            }

            if (entry == null)
            {
                outcome.ChainValid = false;
                outcome.TamperedRecords++;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "RECORD_PARSE_ERROR",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    Message = $"Null JSON record in '{fileName}' at byte offset {lineStartOffset} (line {lineNumber})."
                });
                return;
            }

            if (outcome.CurrentSeq == long.MaxValue)
            {
                outcome.SequenceExhausted = true;
                outcome.ChainValid = false;
                outcome.TamperedRecords++;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "SEQUENCE_OVERFLOW",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    Message = $"Record in '{fileName}' at byte offset {lineStartOffset} (line {lineNumber}) is past the largest representable sequence number."
                });
                return;
            }

            outcome.CurrentSeq++;
            long seq = outcome.CurrentSeq;
            if (outcome.FirstSeqObserved == 0)
            {
                outcome.FirstSeqObserved = seq;
            }

            outcome.LastSeqObserved = seq;
            outcome.ObservedRecords++;
            outcome.LastRecordByteOffset = lineStartOffset;

            // A record counts as verified only when every check on it passed: entry hash, previous-hash link,
            // rolling Merkle root and hash-version rule. Parsed counts and observed sequence bounds are kept apart.
            bool recordFailed = false;
            if (!TamperProofLogChain.TryComputeEntryHash(entry, _hmacKey, out string computedHash) ||
                !string.Equals(computedHash, entry.TamperProofHash, StringComparison.Ordinal))
            {
                outcome.ChainValid = false;
                recordFailed = true;
                outcome.TamperedRecords++;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "RECORD_TAMPERED",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    SequenceNumber = seq,
                    Message = $"Entry hash mismatch in '{fileName}' at byte offset {lineStartOffset} (line {lineNumber}, seq {seq}, LogId={entry.LogId})."
                });
            }

            if (!string.Equals(entry.PreviousEntryHash, outcome.LastHash, StringComparison.Ordinal))
            {
                outcome.ChainValid = false;
                recordFailed = true;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "CHAIN_LINK_BROKEN",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    SequenceNumber = seq,
                    Message = $"Previous-entry hash link broken in '{fileName}' at byte offset {lineStartOffset} (line {lineNumber}, seq {seq}): expected '{outcome.LastHash}', found '{entry.PreviousEntryHash}'."
                });
            }

            string nextMerkle = TamperProofLogChain.ComputeMerkleNode(outcome.RollingMerkle, entry.TamperProofHash);
            if (!string.Equals(entry.MerkleRoot, nextMerkle, StringComparison.Ordinal))
            {
                outcome.ChainValid = false;
                recordFailed = true;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "MERKLE_ROOT_MISMATCH",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    SequenceNumber = seq,
                    Message = $"Rolling Merkle root mismatch in '{fileName}' at byte offset {lineStartOffset} (line {lineNumber}, seq {seq})."
                });
            }

            if (entry.HashVersion == TamperProofLogChain.KeyedHashVersion)
            {
                outcome.KeyedSeen = true;
            }
            else if (outcome.KeyedSeen)
            {
                outcome.ChainValid = false;
                recordFailed = true;
                outcome.FirstFailureByteOffset ??= lineStartOffset;
                outcome.AddFinding(new WormDrDrillFinding
                {
                    Code = "HASH_VERSION_DOWNGRADE",
                    Severity = "Critical",
                    FileName = fileName,
                    ByteOffset = lineStartOffset,
                    LineNumber = lineNumber,
                    SequenceNumber = seq,
                    Message = $"Unkeyed hash version {entry.HashVersion} found after HMAC-keyed (v3) entries in '{fileName}' at byte offset {lineStartOffset}."
                });
            }

            outcome.RollingMerkle = nextMerkle;
            outcome.LastHash = entry.TamperProofHash;
            if (!recordFailed)
            {
                outcome.VerifiedRecords++;
                if (outcome.FirstSeqVerified == 0)
                {
                    outcome.FirstSeqVerified = seq;
                }

                outcome.LastSeqVerified = seq;
            }
        }

        private async Task<WormDrDrillReport> FinalizeAndWriteReportAsync(
            WormDrDrillReport report,
            string reportOutputPath,
            CancellationToken cancellationToken)
        {
            report.CompletedAtUtc = DateTimeOffset.UtcNow;
            report.Passed = report.ManifestValid
                && (report.ManifestSignatureVerified != false)
                && (report.ManifestTrustedSignerVerified != false)
                && report.AllFileHashesValid
                && report.MerkleChainValid
                && report.SequenceContinuous
                && report.MissingSegmentCount == 0
                && report.TamperedCount == 0
                && report.GapCount == 0
                && report.Findings.Count == 0;

            report.Summary = report.Passed
                ? $"DR drill PASSED: restored and verified {report.VerifiedSegmentCount}/{report.ExpectedSegmentCount} segment(s) and {report.VerifiedRecordCount} record(s) with 0 gaps, 0 tampered, 0 missing."
                : report.VerificationStatus == "UnverifiedTail"
                ? $"DR drill NOT CERTIFIED (unverified tail): restored and verified {report.VerifiedSegmentCount}/{report.ExpectedSegmentCount} segment(s) and {report.VerifiedRecordCount} record(s) inside the bundle, but the range's tail was never sealed, so nothing independent witnesses its end."
                : $"DR drill FAILED: {report.Findings.Count} finding(s) (missing={report.MissingSegmentCount}, tampered={report.TamperedCount}, gaps={report.GapCount}, manifestValid={report.ManifestValid}, chainValid={report.MerkleChainValid}).";

            report.ReportSha256 = report.ComputeReportSha256();
            if (_signReport != null)
            {
                var sig = _signReport(Encoding.UTF8.GetBytes(report.ComputeCanonicalPayload()));
                report.SignedByKeyId = sig.KeyId;
                report.SignatureAlgorithm = sig.Algorithm;
                report.PublicKeySpkiBase64 = sig.PublicKeySpkiBase64;
                report.ReportSignatureBase64 = sig.SignatureBase64;
            }

            byte[] reportBytes = JsonSerializer.SerializeToUtf8Bytes(report, TumLogIndentedJsonSerializerContext.Default.WormDrDrillReport);
            await DirectoryWormArchiveTarget.WriteJsonAtomicallyAsync(reportOutputPath, reportBytes, overwrite: false, cancellationToken).ConfigureAwait(false);
            return report;
        }

        /// <summary>
        /// Read-only form of the drill for archive evidence: the same bundle checks, run against the archived bytes in
        /// place (nothing is restored or written), answering only yes or no. The manifest must resolve inside the bundle,
        /// the bundle must hold exactly the declared ledger segments, and every declared segment must have its declared
        /// size and SHA-256 and every record in it must verify: entry hash, previous-hash link, rolling Merkle root, hash
        /// version, and a sequence that continues from the manifest's first one, ending at the declared per-segment and
        /// bundle-level head, Merkle root and counts. A bundle the drill would fail never authorizes a purge, and the
        /// archived bytes the live copy is compared with are the ones this verified (hashed while they were read).
        /// </summary>
        /// <param name="bundleDirectory">The bundle directory holding the manifest and the declared segments.</param>
        /// <param name="manifest">The manifest read from that directory.</param>
        /// <param name="cancellationToken">Cancels the verification.</param>
        internal async Task<bool> VerifyBundleReadOnlyAsync(
            string bundleDirectory,
            WormArchiveManifest manifest,
            CancellationToken cancellationToken)
        {
            if (!manifest.HasValidStructure() ||
                !manifest.VerifyManifestSha256() ||
                !manifest.TailSealed || // an unsealed tail has no independent end witness: never purge evidence
                !Directory.Exists(bundleDirectory))
            {
                return false;
            }

            string manifestPath = Path.Combine(bundleDirectory, WormArchiveManifest.ManifestFileName);
            if (!File.Exists(manifestPath) || !DirectoryWormArchiveTarget.IsResolvedInside(manifestPath, bundleDirectory))
            {
                return false;
            }

            var declared = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var seg in manifest.Segments)
            {
                if (!declared.Add(seg.FileName))
                {
                    return false;
                }
            }

            // The same undeclared-file rule and filename pattern as the drill's UNEXPECTED_SEGMENT_FILE.
            foreach (string diskFile in Directory.GetFiles(bundleDirectory, LedgerFileReader.FilePattern))
            {
                if (!declared.Contains(Path.GetFileName(diskFile)))
                {
                    return false;
                }
            }

            string expectedPrev = string.IsNullOrWhiteSpace(manifest.InitialPreviousEntryHash)
                ? TamperProofLogChain.GenesisHash
                : manifest.InitialPreviousEntryHash;
            string rollingMerkle = string.IsNullOrWhiteSpace(manifest.InitialMerkleRoot)
                ? TamperProofLogChain.GenesisHash
                : manifest.InitialMerkleRoot;
            long currentSeq = manifest.TotalRecordCount > 0 && manifest.FirstRecordSeq > 0 ? manifest.FirstRecordSeq - 1 : 0;
            bool keyedSeen = false;
            long totalVerified = 0;
            long firstSeq = 0;
            long lastSeq = 0;

            foreach (var seg in manifest.Segments)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string archivedFile;
                try
                {
                    archivedFile = DirectoryWormArchiveTarget.ResolveContainedPath(bundleDirectory, seg.FileName);
                }
                catch (ArgumentException)
                {
                    return false;
                }

                // Bytes reached through a link to somewhere else (even inside the archive root) are not evidence that
                // this bundle can be restored.
                if (!File.Exists(archivedFile) || !DirectoryWormArchiveTarget.IsResolvedInside(archivedFile, bundleDirectory))
                {
                    return false;
                }

                SegmentScanOutcome scan;
                string sha256;
                try
                {
                    using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    scan = await VerifyRestoredSegmentAsync(
                        archivedFile, seg, expectedPrev, rollingMerkle, currentSeq, keyedSeen,
                        findingBudget: 0, failFast: true, hasher, cancellationToken).ConfigureAwait(false);
                    sha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return false;
                }

                if (scan.Aborted ||
                    !scan.ChainValid ||
                    scan.TamperedRecords != 0 ||
                    scan.BytesRead != seg.SizeBytes ||
                    !string.Equals(sha256, seg.Sha256, StringComparison.OrdinalIgnoreCase) ||
                    scan.VerifiedRecords != seg.RecordCount)
                {
                    return false;
                }

                if (seg.RecordCount > 0 &&
                    (scan.FirstSeqObserved != seg.FirstRecordSeq ||
                     scan.LastSeqObserved != seg.LastRecordSeq ||
                     !string.Equals(scan.LastHash, seg.LastEntryHash, StringComparison.Ordinal) ||
                     !string.Equals(scan.RollingMerkle, seg.MerkleRoot, StringComparison.Ordinal)))
                {
                    return false;
                }

                if (scan.VerifiedRecords > 0)
                {
                    if (firstSeq == 0)
                    {
                        firstSeq = scan.FirstSeqObserved;
                    }

                    lastSeq = scan.LastSeqObserved;
                }

                expectedPrev = scan.LastHash;
                rollingMerkle = scan.RollingMerkle;
                currentSeq = scan.CurrentSeq;
                keyedSeen = scan.KeyedSeen;
                totalVerified += scan.VerifiedRecords;
            }

            return totalVerified == manifest.TotalRecordCount &&
                   (manifest.TotalRecordCount == 0 || (firstSeq == manifest.FirstRecordSeq && lastSeq == manifest.LastRecordSeq)) &&
                   string.Equals(expectedPrev, manifest.ChainHeadHash, StringComparison.Ordinal) &&
                   string.Equals(rollingMerkle, manifest.MerkleRoot, StringComparison.Ordinal);
        }

        /// <summary>
        /// The manifest trust decision of a drill with this policy, as a yes/no: the archive inventory uses it so a bundle
        /// the drill would refuse for its signature (missing, invalid or untrusted signer) cannot authorize a purge.
        /// </summary>
        internal static bool ManifestSatisfiesTrustPolicy(
            WormArchiveManifest manifest,
            IReadOnlyList<byte[]> trustedKeys,
            bool requireTrustedManifestSignature)
        {
            bool hasSignatureFields =
                !string.IsNullOrWhiteSpace(manifest.ManifestSignatureBase64) ||
                !string.IsNullOrWhiteSpace(manifest.PublicKeySpkiBase64);
            if (!hasSignatureFields)
            {
                return !requireTrustedManifestSignature;
            }

            string canonicalPayload = manifest.ComputeCanonicalPayload();
            if (!VerifyEmbeddedEcdsaSignature(
                    canonicalPayload,
                    manifest.PublicKeySpkiBase64,
                    manifest.ManifestSignatureBase64,
                    manifest.SignatureAlgorithm))
            {
                return false;
            }

            if (trustedKeys.Count > 0)
            {
                return VerifyAgainstTrustedKeys(
                    canonicalPayload,
                    manifest.PublicKeySpkiBase64,
                    manifest.ManifestSignatureBase64,
                    manifest.SignatureAlgorithm,
                    trustedKeys);
            }

            return !requireTrustedManifestSignature;
        }

        public static bool VerifyEmbeddedEcdsaSignature(
            string canonicalPayload,
            string? publicKeySpkiBase64,
            string? signatureBase64,
            string? algorithm)
        {
            if (string.IsNullOrWhiteSpace(publicKeySpkiBase64) ||
                string.IsNullOrWhiteSpace(signatureBase64) ||
                !string.Equals(algorithm, "ECDSA-P256-SHA256", StringComparison.Ordinal))
            {
                return false;
            }

            try
            {
                byte[] spki = Convert.FromBase64String(publicKeySpkiBase64);
                byte[] signature = Convert.FromBase64String(signatureBase64);
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
                return ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonicalPayload), signature, HashAlgorithmName.SHA256);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                return false;
            }
        }

        private static bool IsAsciiWhitespace(ReadOnlySpan<byte> span)
        {
            foreach (byte b in span)
            {
                if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
                {
                    return false;
                }
            }

            return true;
        }
    }
}
