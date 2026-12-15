// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Persistence and boundary-resolution helper for <see cref="WormRetentionAnchor"/>.
    /// </summary>
    internal static class WormRetentionAnchorStore
    {
        public static string GetAnchorPath(string ledgerDirectory)
            => Path.Combine(Path.GetFullPath(ledgerDirectory), WormRetentionAnchor.AnchorFileName);

        public static bool TryLoadAnchor(
            string ledgerDirectory,
            byte[]? hmacKey,
            out WormRetentionAnchor? anchor,
            out bool corrupt)
        {
            anchor = null;
            corrupt = false;
            string path = GetAnchorPath(ledgerDirectory);

            // Invariant: only a path with no directory entry at all means "never purged". File.Exists is false for a
            // directory, on access errors and for a link whose target is missing, so absence is decided by attempting
            // the read and, when the read reports "not found", by asking whether anything is there: a directory, a
            // permission failure, any other read error, or a dangling link is a recovery error and blocks appends and
            // purges.
            try
            {
                byte[] bytes;
                try
                {
                    bytes = File.ReadAllBytes(path);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // A symbolic link (or reparse point) whose target is gone reads as "not found" too, but its entry
                    // exists: the anchor was put there, so it is unreadable, not absent.
                    if (HasDirectoryEntry(path))
                    {
                        corrupt = true;
                        return false;
                    }

                    return true;
                }

                var parsed = JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormRetentionAnchor);
                if (parsed == null ||
                    !LedgerFileOrder.IsSafeSegmentFileName(parsed.LastPurgedFileName) ||
                    !parsed.VerifyIntegrity(hmacKey))
                {
                    corrupt = true;
                    return false;
                }

                anchor = parsed;
                return true;
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                corrupt = true;
                return false;
            }
        }

        private static bool HasDirectoryEntry(string path)
        {
            try
            {
                var info = new FileInfo(path);
                return info.Exists || info.LinkTarget != null || Directory.Exists(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return true; // cannot tell: fail closed
            }
        }

        public static bool ResolveStartBoundary(
            WormRetentionAnchor? anchor,
            IReadOnlyList<string> survivingFiles,
            out string expectedPrev,
            out string rollingMerkle,
            out long entryCount,
            out bool keyedSeen)
        {
            if (anchor == null)
            {
                expectedPrev = TamperProofLogChain.GenesisHash;
                rollingMerkle = TamperProofLogChain.GenesisHash;
                entryCount = 0;
                keyedSeen = false;
                return true;
            }

            if (survivingFiles.Count == 0)
            {
                expectedPrev = anchor.PreviousEntryHash;
                rollingMerkle = anchor.RollingMerkleRoot;
                entryCount = anchor.PurgedEntryCount;
                keyedSeen = anchor.KeyedSeen;
                return true;
            }

            string firstFileName = Path.GetFileName(survivingFiles[0]);
            int cmp = LedgerFileOrder.Comparer.Compare(firstFileName, anchor.LastPurgedFileName);
            if (cmp > 0)
            {
                expectedPrev = anchor.PreviousEntryHash;
                rollingMerkle = anchor.RollingMerkleRoot;
                entryCount = anchor.PurgedEntryCount;
                keyedSeen = anchor.KeyedSeen;
                return true;
            }

            if (cmp == 0)
            {
                // Crash-recovery window: anchor persisted atomically just before unlinking LastPurgedFileName.
                expectedPrev = anchor.PriorPreviousEntryHash;
                rollingMerkle = anchor.PriorRollingMerkleRoot;
                entryCount = anchor.PriorPurgedEntryCount;
                keyedSeen = anchor.PriorKeyedSeen;
                return true;
            }

            // Unexpected file strictly older than the trusted purge boundary.
            expectedPrev = TamperProofLogChain.GenesisHash;
            rollingMerkle = TamperProofLogChain.GenesisHash;
            entryCount = 0;
            keyedSeen = false;
            return false;
        }

        /// <summary>
        /// True when <paramref name="firstSurvivingFile"/> is the segment the anchor says was purged: the purge committed
        /// the anchor but its unlink did not happen, so the file is replayed from the prior boundary.
        /// </summary>
        public static bool IsPendingUnlinkFile(WormRetentionAnchor? anchor, string? firstSurvivingFile)
            => anchor != null &&
               firstSurvivingFile != null &&
               LedgerFileOrder.Comparer.Compare(Path.GetFileName(firstSurvivingFile), anchor.LastPurgedFileName) == 0;

        /// <summary>
        /// True when the chain state reached after replaying a pending-unlink file is exactly what the committed anchor
        /// recorded for it. A file that lost its last whole records ends earlier and must neither be accepted as the
        /// chain's head nor sealed as history.
        /// </summary>
        public static bool EndsAtCommittedAnchor(WormRetentionAnchor anchor, long entryCount, string lastHash, string merkleRoot)
            => entryCount == anchor.PurgedEntryCount &&
               string.Equals(lastHash, anchor.PreviousEntryHash, StringComparison.Ordinal) &&
               string.Equals(merkleRoot, anchor.RollingMerkleRoot, StringComparison.Ordinal);

        public static Task WriteAnchorAtomicallyAsync(
            string ledgerDirectory,
            WormRetentionAnchor anchor,
            CancellationToken cancellationToken)
        {
            string path = GetAnchorPath(ledgerDirectory);
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(anchor, TumLogIndentedJsonSerializerContext.Default.WormRetentionAnchor);
            return DirectoryWormArchiveTarget.WriteJsonAtomicallyAsync(path, bytes, overwrite: true, cancellationToken);
        }
    }

    /// <summary>
    /// Retention-lifecycle purger for expired live WORM ledger segments.
    /// Evaluates Gregorian UTC expiration (<see cref="TumLogOptions.WormRetentionDays"/>), optional legal/freeze holds,
    /// contiguous-prefix chain continuity, and the configurable archive-required guard
    /// (<c>requireArchiveBeforePurge</c>, default off).
    /// Persists a trusted <see cref="WormRetentionAnchor"/> atomically before deleting any contiguous prefix so
    /// live chain verification and cold archiving resume cleanly without resetting sequence numbers.
    /// </summary>
    public sealed class WormRetentionPurger
    {
        private readonly byte[]? _hmacKey;
        private readonly Action<string> _flushDirectory;

        /// <param name="hmacKey">Ledger HMAC key, if the ledger is keyed.</param>
        /// <param name="flushDirectory">Commits a directory's entries to disk; defaults to <see cref="DirectoryDurability.Flush(string)"/>.</param>
        public WormRetentionPurger(byte[]? hmacKey = null, Action<string>? flushDirectory = null)
        {
            _hmacKey = hmacKey != null ? (byte[])hmacKey.Clone() : null;
            _flushDirectory = flushDirectory ?? DirectoryDurability.Flush;
        }

        public async Task<WormRetentionPurgeResult> PurgeExpiredSegmentsAsync(
            string ledgerDirectory,
            int wormRetentionDays,
            bool requireArchiveBeforePurge = false,
            IWormArchiveTarget? archiveTarget = null,
            Func<DateOnly, CancellationToken, ValueTask<bool>>? isSegmentFrozenAsync = null,
            DateOnly? utcToday = null,
            bool dryRun = false,
            CancellationToken cancellationToken = default,
            Action<string>? onSegmentPurged = null)
        {
            if (string.IsNullOrWhiteSpace(ledgerDirectory))
            {
                throw new ArgumentException("Ledger directory is required.", nameof(ledgerDirectory));
            }

            if (wormRetentionDays < 1 || wormRetentionDays > 36500)
            {
                throw new ArgumentOutOfRangeException(nameof(wormRetentionDays), wormRetentionDays,
                    "WormRetentionDays must be between 1 and 36500.");
            }

            var result = new WormRetentionPurgeResult
            {
                DryRun = dryRun,
                RequireArchiveBeforePurge = requireArchiveBeforePurge,
                WormRetentionDays = wormRetentionDays
            };

            string fullDir = Path.GetFullPath(ledgerDirectory);
            if (!Directory.Exists(fullDir))
            {
                result.Succeeded = true;
                result.Message = $"Ledger directory '{fullDir}' does not exist; nothing to purge.";
                return result;
            }

            // One purge per ledger directory at a time, and none while that ledger is being verified.
            using var exclusive = await LedgerPurgeGate.For(fullDir).EnterPurgeAsync(cancellationToken).ConfigureAwait(false);

            DateOnly today = utcToday ?? DateOnly.FromDateTime(DateTime.UtcNow);
            var files = LedgerFileOrder.Sort(Directory.GetFiles(fullDir, LedgerFileReader.FilePattern));

            if (!WormRetentionAnchorStore.TryLoadAnchor(fullDir, _hmacKey, out var existingAnchor, out bool anchorCorrupt) || anchorCorrupt)
            {
                result.Succeeded = false;
                result.Errors.Add("Existing retention purge anchor is corrupt or failed integrity verification.");
                result.Message = "Retention purge aborted: existing retention purge anchor is corrupt or failed integrity verification.";
                return result;
            }

            if (!WormRetentionAnchorStore.ResolveStartBoundary(
                    existingAnchor,
                    files,
                    out string expectedPrev,
                    out string rollingMerkle,
                    out long globalSeq,
                    out bool keyedSeen))
            {
                result.Succeeded = false;
                result.Errors.Add("Surviving ledger segments are inconsistent with the trusted retention purge anchor.");
                result.Message = "Retention purge aborted: surviving ledger segments are inconsistent with the trusted retention purge anchor.";
                return result;
            }

            DirectoryWormArchiveTarget.DirectoryArchiveInventory? archiveInventory = null;
            S3WormArchiveTarget.S3ArchiveInventory? s3Inventory = null;
            bool canDeleteContiguousPrefix = true;

            // Invariant: an anchor moves the boundary only past deletions that are already durable. A previous call may
            // have unlinked a segment and then failed to flush (or to remove its sidecar), so before the first anchor of
            // this call the directory is flushed once; every later iteration flushes its own deletions before the next.
            bool priorDeletionsCommitted = false;

            for (int index = 0; index < files.Count; index++)
            {
                string filePath = files[index];
                cancellationToken.ThrowIfCancellationRequested();
                string fileName = Path.GetFileName(filePath);
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                    !LedgerFileOrder.TryParseDate(fileName, out DateOnly segmentDay))
                {
                    continue;
                }

                result.EvaluatedSegmentCount++;

                // Active day and in-retention segments are never eligible for purge.
                int ageDays = today.DayNumber - segmentDay.DayNumber;
                if (segmentDay >= today || ageDays <= wormRetentionDays)
                {
                    result.SkippedInRetentionSegments.Add(fileName);
                    canDeleteContiguousPrefix = false;
                    continue;
                }

                try
                {
                    // Honor legal hold / retention freeze policies before deleting.
                    if (isSegmentFrozenAsync != null &&
                        await isSegmentFrozenAsync(segmentDay, cancellationToken).ConfigureAwait(false))
                    {
                        result.SkippedFrozenSegments.Add(fileName);
                        canDeleteContiguousPrefix = false;
                        continue;
                    }

                    // Only delete a contiguous prefix so surviving segments never suffer an interior chain gap.
                    if (!canDeleteContiguousPrefix)
                    {
                        result.DeferredForContinuitySegments.Add(fileName);
                        continue;
                    }

                    // Configurable fail-closed archive guard: refuse to purge unarchived segments when enabled.
                    if (requireArchiveBeforePurge)
                    {
                        if (archiveTarget == null)
                        {
                            result.RefusedUnarchivedSegments.Add(fileName);
                            canDeleteContiguousPrefix = false;
                            continue;
                        }

                        long sizeBytes = new FileInfo(filePath).Length;
                        string sha256 = await DirectoryWormArchiveTarget.ComputeFileSha256Async(filePath, cancellationToken).ConfigureAwait(false);
                        bool archived;
                        if (archiveTarget is DirectoryWormArchiveTarget dirTarget)
                        {
                            archiveInventory ??= await dirTarget.LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
                            archived = await archiveInventory.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
                        }
                        else if (archiveTarget is S3WormArchiveTarget s3Target)
                        {
                            s3Inventory ??= await s3Target.LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
                            archived = await s3Inventory.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
                        }
                        else
                        {
                            archived = await archiveTarget.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
                        }

                        if (!archived)
                        {
                            result.RefusedUnarchivedSegments.Add(fileName);
                            canDeleteContiguousPrefix = false;
                            continue;
                        }
                    }

                    // Verify chain continuity through this segment to compute the exact trusted post-purge boundary.
                    var (segOk, nextPrev, nextMerkle, nextSeq, nextKeyed, scanError) = await ScanSegmentForAnchorAsync(
                        filePath,
                        fileName,
                        expectedPrev,
                        rollingMerkle,
                        globalSeq,
                        keyedSeen,
                        _hmacKey,
                        cancellationToken).ConfigureAwait(false);

                    if (!segOk)
                    {
                        result.Errors.Add(scanError ?? $"Failed to verify segment '{fileName}' before purge.");
                        break;
                    }

                    // Invariant: a committed anchor is never replaced by a boundary that is not at least as far along.
                    // The first surviving file is the one a committed anchor left behind when its unlink failed; replayed
                    // from the prior boundary, it must end exactly where that anchor recorded, or it lost records.
                    if (index == 0 && existingAnchor != null && WormRetentionAnchorStore.IsPendingUnlinkFile(existingAnchor, filePath) &&
                        !WormRetentionAnchorStore.EndsAtCommittedAnchor(existingAnchor, nextSeq, nextPrev, nextMerkle))
                    {
                        result.Errors.Add($"Refusing to purge '{fileName}': it was left by an unfinished purge and does not end where the committed purge anchor says (it lost records, or was altered).");
                        break;
                    }

                    // The chain inside the segment can verify after whole trailing lines are lost: its end must also
                    // match what the next segment and its sealed checkpoint recorded.
                    string? endError = await CheckSegmentEndAsync(files, index, nextPrev, nextSeq, cancellationToken).ConfigureAwait(false);
                    if (endError != null)
                    {
                        result.Errors.Add(endError);
                        break;
                    }

                    if (!dryRun)
                    {
                        var anchor = new WormRetentionAnchor
                        {
                            SchemaVersion = WormRetentionAnchor.CurrentSchemaVersion,
                            LastPurgedFileName = fileName,
                            LastPurgedSegmentDateUtc = segmentDay.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                            PreviousEntryHash = nextPrev,
                            RollingMerkleRoot = nextMerkle,
                            PurgedEntryCount = nextSeq,
                            KeyedSeen = nextKeyed,
                            PriorPreviousEntryHash = expectedPrev,
                            PriorRollingMerkleRoot = rollingMerkle,
                            PriorPurgedEntryCount = globalSeq,
                            PriorKeyedSeen = keyedSeen,
                            UpdatedAtUtc = DateTimeOffset.UtcNow,
                            IntegrityAlgorithm = _hmacKey is { Length: > 0 } ? "hmac-sha256" : "sha256"
                        };
                        anchor.AnchorIntegrityHash = anchor.ComputeIntegrityHash(_hmacKey);

                        if (!priorDeletionsCommitted)
                        {
                            _flushDirectory(fullDir);
                            priorDeletionsCommitted = true;
                        }

                        // Persist trusted boundary BEFORE unlinking the segment file.
                        await WormRetentionAnchorStore.WriteAnchorAtomicallyAsync(fullDir, anchor, cancellationToken).ConfigureAwait(false);

                        // The renamed anchor is durable only once the ledger directory is flushed; an unconfirmed
                        // flush throws and stops the purge before this segment is deleted.
                        _flushDirectory(fullDir);
                        File.Delete(filePath);
                        result.PurgedSegments.Add(fileName);
                        onSegmentPurged?.Invoke(fileName);

                        expectedPrev = nextPrev;
                        rollingMerkle = nextMerkle;
                        globalSeq = nextSeq;
                        keyedSeen = nextKeyed;

                        string checkpointPath = filePath + ".checkpoint.json";
                        try
                        {
                            if (File.Exists(checkpointPath))
                            {
                                File.Delete(checkpointPath);
                            }
                        }
                        catch (Exception cpEx) when (cpEx is IOException or UnauthorizedAccessException)
                        {
                            result.Errors.Add($"Purged segment '{fileName}' but failed to remove checkpoint sidecar: {cpEx.Message}");
                            break;
                        }

                        // Commit the deletions before the next anchor moves the boundary further.
                        _flushDirectory(fullDir);
                    }
                    else
                    {
                        result.PurgedSegments.Add(fileName);
                        expectedPrev = nextPrev;
                        rollingMerkle = nextMerkle;
                        globalSeq = nextSeq;
                        keyedSeen = nextKeyed;
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    result.Errors.Add($"Error processing segment '{fileName}': {ex.Message}");
                    break;
                }
            }

            result.Succeeded = result.RefusedUnarchivedSegments.Count == 0 && result.Errors.Count == 0;
            if (result.Errors.Count > 0)
            {
                result.Message = $"Retention purge encountered {result.Errors.Count} error(s) after purging {result.PurgedSegments.Count} segment(s) (dryRun={dryRun}): {result.Errors[0]}";
            }
            else if (result.RefusedUnarchivedSegments.Count > 0)
            {
                result.Message = $"Retention purge refused {result.RefusedUnarchivedSegments.Count} expired segment(s) because RequireArchiveBeforePurge is enabled and they have not been verified in cold archive (purged={result.PurgedSegments.Count}, deferred={result.DeferredForContinuitySegments.Count}, dryRun={dryRun}).";
            }
            else if (dryRun)
            {
                result.Message = $"Dry run: {result.PurgedSegments.Count} expired segment(s) eligible for purge (inRetention={result.SkippedInRetentionSegments.Count}, frozen={result.SkippedFrozenSegments.Count}, deferred={result.DeferredForContinuitySegments.Count}).";
            }
            else
            {
                result.Message = $"Retention purge removed {result.PurgedSegments.Count} expired segment(s) (inRetention={result.SkippedInRetentionSegments.Count}, frozen={result.SkippedFrozenSegments.Count}, deferred={result.DeferredForContinuitySegments.Count}).";
            }

            return result;
        }

        private static async Task<string?> CheckSegmentEndAsync(
            IReadOnlyList<string> files,
            int index,
            string lastHash,
            long entryCount,
            CancellationToken cancellationToken)
        {
            string fileName = Path.GetFileName(files[index]);
            if (!TamperProofLogChain.CheckpointAgreesWith(files[index], lastHash, entryCount))
            {
                return $"Refusing to purge '{fileName}': it does not match its sealed checkpoint.";
            }

            for (int next = index + 1; next < files.Count; next++)
            {
                await using var fs = new FileStream(files[next], FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                string? line;
                do
                {
                    line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                }
                while (line != null && string.IsNullOrWhiteSpace(line));

                if (line == null)
                {
                    continue;
                }

                TumLogEntry? first = null;
                try
                {
                    first = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                }
                catch (JsonException)
                {
                    // Treated as a mismatch below.
                }

                return string.Equals(first?.PreviousEntryHash, lastHash, StringComparison.Ordinal)
                    ? null
                    : $"Refusing to purge '{fileName}': the next segment '{Path.GetFileName(files[next])}' does not continue from its last entry.";
            }

            return null;
        }

        private static async Task<(bool Ok, string LastHash, string RollingMerkle, long EntryCount, bool KeyedSeen, string? Error)> ScanSegmentForAnchorAsync(
            string filePath,
            string fileName,
            string expectedPrev,
            string rollingMerkle,
            long globalSeq,
            bool keyedSeen,
            byte[]? hmacKey,
            CancellationToken cancellationToken)
        {
            await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

            string? line;
            while ((line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false)) != null)
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                TumLogEntry? entry;
                try
                {
                    entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                }
                catch (JsonException)
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': corrupt JSON record encountered while computing retention anchor.");
                }

                if (entry == null)
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': null JSON record encountered while computing retention anchor.");
                }

                if (!TamperProofLogChain.TryComputeEntryHash(entry, hmacKey, out string computedHash) ||
                    !string.Equals(computedHash, entry.TamperProofHash, StringComparison.Ordinal))
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': entry hash verification failed (LogId={entry.LogId}).");
                }

                if (!string.Equals(entry.PreviousEntryHash, expectedPrev, StringComparison.Ordinal))
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': chain link broken (LogId={entry.LogId}).");
                }

                string nextMerkle = TamperProofLogChain.ComputeMerkleNode(rollingMerkle, entry.TamperProofHash);
                if (!string.Equals(entry.MerkleRoot, nextMerkle, StringComparison.Ordinal))
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': Merkle root mismatch (LogId={entry.LogId}).");
                }

                if (entry.HashVersion == TamperProofLogChain.KeyedHashVersion)
                {
                    keyedSeen = true;
                }
                else if (keyedSeen)
                {
                    return (false, expectedPrev, rollingMerkle, globalSeq, keyedSeen,
                        $"Refusing to purge '{fileName}': keyed hash version downgrade detected (LogId={entry.LogId}).");
                }

                expectedPrev = entry.TamperProofHash;
                rollingMerkle = nextMerkle;
                globalSeq++;
            }

            return (true, expectedPrev, rollingMerkle, globalSeq, keyedSeen, null);
        }
    }
}
