// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Retention-lifecycle purger for expired live WORM ledger segments.
    /// Evaluates Gregorian UTC expiration (<see cref="TumLogOptions.WormRetentionDays"/>), optional legal/freeze holds,
    /// and the configurable archive-required guard (<c>requireArchiveBeforePurge</c>, default off).
    /// When the guard is enabled, purge fails closed and refuses to delete any expired segment that has not been
    /// verified-archived in the configured <see cref="IWormArchiveTarget"/>.
    /// </summary>
    public sealed class WormRetentionPurger
    {
        public async Task<WormRetentionPurgeResult> PurgeExpiredSegmentsAsync(
            string ledgerDirectory,
            int wormRetentionDays,
            bool requireArchiveBeforePurge = false,
            IWormArchiveTarget? archiveTarget = null,
            Func<DateOnly, CancellationToken, ValueTask<bool>>? isSegmentFrozenAsync = null,
            DateOnly? utcToday = null,
            bool dryRun = false,
            CancellationToken cancellationToken = default)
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

            DateOnly today = utcToday ?? DateOnly.FromDateTime(DateTime.UtcNow);
            var files = LedgerFileOrder.Sort(Directory.GetFiles(fullDir, LedgerFileReader.FilePattern));

            foreach (string filePath in files)
            {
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
                    continue;
                }

                // Honor legal hold / retention freeze policies before deleting.
                if (isSegmentFrozenAsync != null &&
                    await isSegmentFrozenAsync(segmentDay, cancellationToken).ConfigureAwait(false))
                {
                    result.SkippedFrozenSegments.Add(fileName);
                    continue;
                }

                // Configurable fail-closed archive guard: refuse to purge unarchived segments when enabled.
                if (requireArchiveBeforePurge)
                {
                    if (archiveTarget == null)
                    {
                        result.RefusedUnarchivedSegments.Add(fileName);
                        continue;
                    }

                    long sizeBytes = new FileInfo(filePath).Length;
                    string sha256 = await DirectoryWormArchiveTarget.ComputeFileSha256Async(filePath, cancellationToken).ConfigureAwait(false);
                    bool archived = await archiveTarget.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
                    if (!archived)
                    {
                        result.RefusedUnarchivedSegments.Add(fileName);
                        continue;
                    }
                }

                if (!dryRun)
                {
                    File.Delete(filePath);
                    string checkpointPath = filePath + ".checkpoint.json";
                    if (File.Exists(checkpointPath))
                    {
                        File.Delete(checkpointPath);
                    }
                }

                result.PurgedSegments.Add(fileName);
            }

            result.Succeeded = result.RefusedUnarchivedSegments.Count == 0;
            result.Message = result.RefusedUnarchivedSegments.Count > 0
                ? $"Retention purge refused {result.RefusedUnarchivedSegments.Count} expired segment(s) because RequireArchiveBeforePurge is enabled and they have not been verified in cold archive (purged={result.PurgedSegments.Count}, dryRun={dryRun})."
                : dryRun
                    ? $"Dry run: {result.PurgedSegments.Count} expired segment(s) eligible for purge (inRetention={result.SkippedInRetentionSegments.Count}, frozen={result.SkippedFrozenSegments.Count})."
                    : $"Retention purge removed {result.PurgedSegments.Count} expired segment(s) (inRetention={result.SkippedInRetentionSegments.Count}, frozen={result.SkippedFrozenSegments.Count}).";

            return result;
        }
    }
}
