// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Local filesystem or mounted NFS / S3-gateway directory target for WORM cold archive bundles.
    /// Enforces path traversal protection, copy-only source semantics, and atomic temp-fsync-move writes.
    /// </summary>
    public sealed class DirectoryWormArchiveTarget : IWormArchiveTarget
    {
        private static readonly Regex ArchiveIdPattern = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.Compiled);

        private readonly string _rootDirectory;

        public DirectoryWormArchiveTarget(string rootDirectory)
        {
            if (string.IsNullOrWhiteSpace(rootDirectory))
            {
                throw new ArgumentException("Archive root directory is required.", nameof(rootDirectory));
            }

            _rootDirectory = Path.GetFullPath(rootDirectory);
        }

        public string TargetKind => "directory";
        public string TargetLocation => _rootDirectory;

        /// <summary>Validates an archive identifier so it cannot traverse directories or inject special path chars.</summary>
        public static bool IsValidArchiveId(string? archiveId)
        {
            if (string.IsNullOrWhiteSpace(archiveId))
            {
                return false;
            }

            if (archiveId.Contains("..", StringComparison.Ordinal) ||
                archiveId.IndexOfAny(['/', '\\', ':', '\0']) >= 0)
            {
                return false;
            }

            return ArchiveIdPattern.IsMatch(archiveId);
        }

        /// <summary>Returns true if <paramref name="candidate"/> equals or lies inside <paramref name="directory"/>.</summary>
        public static bool IsSameOrInside(string candidate, string directory)
        {
            string c = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate)) + Path.DirectorySeparatorChar;
            string d = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar;
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return c.StartsWith(d, cmp);
        }

        /// <summary>Resolves a child path and fails closed if canonical resolution escapes <paramref name="rootDir"/>.</summary>
        public static string ResolveContainedPath(string rootDir, string childName)
        {
            string fullRoot = Path.GetFullPath(rootDir);
            string combined = Path.GetFullPath(Path.Combine(fullRoot, childName));
            string rootPrefix = Path.TrimEndingDirectorySeparator(fullRoot) + Path.DirectorySeparatorChar;
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!combined.StartsWith(rootPrefix, cmp))
            {
                throw new ArgumentException($"Path '{childName}' escapes target directory boundary.");
            }

            return combined;
        }

        public async Task<string> WriteArchiveBundleAsync(
            string archiveId,
            IReadOnlyList<(string SourcePath, string FileName, string ExpectedSha256)> segments,
            WormArchiveManifest manifest,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(segments);
            ArgumentNullException.ThrowIfNull(manifest);

            if (!IsValidArchiveId(archiveId))
            {
                throw new ArgumentException($"Invalid archive identifier '{archiveId}'.", nameof(archiveId));
            }

            Directory.CreateDirectory(_rootDirectory);
            string bundleDir = ResolveContainedPath(_rootDirectory, archiveId);
            if (Directory.Exists(bundleDir))
            {
                throw new InvalidOperationException($"Archive bundle '{archiveId}' already exists.");
            }

            string stagingDir = ResolveContainedPath(_rootDirectory, ".staging-" + archiveId + "-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(stagingDir);

            try
            {
                foreach (var (sourcePath, fileName, expectedSha256) in segments)
                {
                    if (!LedgerFileOrder.IsSafeSegmentFileName(fileName))
                    {
                        throw new ArgumentException($"Unsafe segment file name '{fileName}'.");
                    }

                    string destPath = ResolveContainedPath(stagingDir, fileName);
                    string actualSha256 = await CopySegmentDurablyAndHashAsync(sourcePath, destPath, cancellationToken).ConfigureAwait(false);
                    if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new IOException(
                            $"Segment '{fileName}' changed while copying to cold archive (expected SHA-256 {expectedSha256}, copied {actualSha256}).");
                    }
                }

                string manifestPathInStaging = ResolveContainedPath(stagingDir, WormArchiveManifest.ManifestFileName);
                await WriteJsonAtomicallyAsync(
                    manifestPathInStaging,
                    JsonSerializer.SerializeToUtf8Bytes(manifest, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest),
                    overwrite: false,
                    cancellationToken).ConfigureAwait(false);

                Directory.Move(stagingDir, bundleDir);
                return ResolveContainedPath(bundleDir, WormArchiveManifest.ManifestFileName);
            }
            catch
            {
                try
                {
                    if (Directory.Exists(stagingDir))
                    {
                        Directory.Delete(stagingDir, recursive: true);
                    }
                }
                catch
                {
                    // Best-effort staging cleanup; never swallow the primary exception.
                }

                throw;
            }
        }

        public async Task<IReadOnlyList<WormArchiveManifest>> ListManifestsAsync(CancellationToken cancellationToken = default)
        {
            if (!Directory.Exists(_rootDirectory))
            {
                return Array.Empty<WormArchiveManifest>();
            }

            var manifests = new List<WormArchiveManifest>();
            foreach (string subDir in Directory.EnumerateDirectories(_rootDirectory))
            {
                cancellationToken.ThrowIfCancellationRequested();
                string dirName = Path.GetFileName(subDir);
                if (dirName.StartsWith(".", StringComparison.Ordinal) ||
                    string.Equals(dirName, "tenants", StringComparison.OrdinalIgnoreCase) ||
                    !IsValidArchiveId(dirName))
                {
                    continue;
                }

                string manifestPath = Path.Combine(subDir, WormArchiveManifest.ManifestFileName);
                if (!File.Exists(manifestPath))
                {
                    continue;
                }

                try
                {
                    byte[] bytes = await File.ReadAllBytesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
                    var manifest = JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormArchiveManifest);
                    if (manifest != null &&
                        manifest.SchemaVersion == WormArchiveManifest.CurrentSchemaVersion &&
                        IsValidArchiveId(manifest.ArchiveId) &&
                        string.Equals(manifest.ArchiveId, dirName, StringComparison.Ordinal) &&
                        manifest.VerifyManifestSha256())
                    {
                        manifests.Add(manifest);
                    }
                }
                catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
                {
                    // Fail closed: skip unreadable or corrupt manifest entries.
                }
            }

            manifests.Sort((a, b) => b.CreatedAtUtc.CompareTo(a.CreatedAtUtc));
            return manifests;
        }

        public async Task<bool> IsSegmentArchivedAsync(
            string fileName,
            long sizeBytes,
            string sha256,
            CancellationToken cancellationToken = default)
        {
            if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                sizeBytes < 0 ||
                string.IsNullOrWhiteSpace(sha256))
            {
                return false;
            }

            var manifests = await ListManifestsAsync(cancellationToken).ConfigureAwait(false);
            foreach (var manifest in manifests)
            {
                if (manifest.Segments == null)
                {
                    continue;
                }

                foreach (var seg in manifest.Segments)
                {
                    if (!string.Equals(seg.FileName, fileName, StringComparison.Ordinal) ||
                        seg.SizeBytes != sizeBytes ||
                        !string.Equals(seg.Sha256, sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string bundleDir = ResolveContainedPath(_rootDirectory, manifest.ArchiveId);
                    string archivedFile = ResolveContainedPath(bundleDir, fileName);
                    if (!File.Exists(archivedFile))
                    {
                        continue;
                    }

                    var info = new FileInfo(archivedFile);
                    if (info.Length != sizeBytes)
                    {
                        continue;
                    }

                    string archivedSha = await ComputeFileSha256Async(archivedFile, cancellationToken).ConfigureAwait(false);
                    if (string.Equals(archivedSha, sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, CancellationToken cancellationToken = default)
        {
            if (!IsValidArchiveId(archiveId))
            {
                throw new ArgumentException($"Invalid archive identifier '{archiveId}'.", nameof(archiveId));
            }

            string bundleDir = ResolveContainedPath(_rootDirectory, archiveId);
            if (!Directory.Exists(bundleDir))
            {
                throw new DirectoryNotFoundException($"Archive bundle '{archiveId}' was not found.");
            }

            return Task.FromResult(bundleDir);
        }

        internal static async Task<string> CopySegmentDurablyAndHashAsync(
            string sourcePath,
            string destinationPath,
            CancellationToken cancellationToken)
        {
            string tempPath = destinationPath + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
            try
            {
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[64 * 1024];

                await using (var src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, buffer.Length, FileOptions.Asynchronous | FileOptions.SequentialScan))
                await using (var dst = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, buffer.Length, FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    int read;
                    while ((read = await src.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        hasher.AppendData(buffer, 0, read);
                        await dst.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    }

                    await dst.FlushAsync(cancellationToken).ConfigureAwait(false);
                    dst.Flush(flushToDisk: true);
                }

                File.Move(tempPath, destinationPath, overwrite: false);
                return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { }
                }
            }
        }

        internal static async Task WriteJsonAtomicallyAsync(
            string path,
            byte[] utf8Json,
            bool overwrite,
            CancellationToken cancellationToken)
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string tempPath = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
            try
            {
                await using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    await fs.WriteAsync(utf8Json, cancellationToken).ConfigureAwait(false);
                    await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
                    fs.Flush(flushToDisk: true);
                }

                File.Move(tempPath, path, overwrite: overwrite);
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { }
                }
            }
        }

        internal static async Task<string> ComputeFileSha256Async(string filePath, CancellationToken cancellationToken)
        {
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[64 * 1024];
            await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, buffer.Length, FileOptions.Asynchronous | FileOptions.SequentialScan);
            int read;
            while ((read = await fs.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            {
                hasher.AppendData(buffer, 0, read);
            }

            return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        }
    }

    /// <summary>
    /// Copies aged, sealed daily WORM ledger segments plus an atomic cryptographic manifest to an
    /// <see cref="IWormArchiveTarget"/>. Never moves or deletes live ledger segments.
    /// </summary>
    public sealed class WormColdArchiver
    {
        public const string DefaultToolVersion = "1.0.0";

        private readonly string _ledgerDirectory;
        private readonly IWormArchiveTarget _target;
        private readonly byte[]? _hmacKey;
        private readonly string _tenantId;
        private readonly string _toolVersion;
        private readonly Func<byte[], WormArtifactSignature>? _signManifest;

        public WormColdArchiver(
            string ledgerDirectory,
            IWormArchiveTarget target,
            byte[]? hmacKey = null,
            string tenantId = "default",
            string toolVersion = DefaultToolVersion,
            Func<byte[], WormArtifactSignature>? signManifest = null)
        {
            if (string.IsNullOrWhiteSpace(ledgerDirectory))
            {
                throw new ArgumentException("Ledger directory is required.", nameof(ledgerDirectory));
            }

            _ledgerDirectory = Path.GetFullPath(ledgerDirectory);
            _target = target ?? throw new ArgumentNullException(nameof(target));
            _hmacKey = hmacKey != null ? (byte[])hmacKey.Clone() : null;
            _tenantId = string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId.Trim();
            _toolVersion = string.IsNullOrWhiteSpace(toolVersion) ? DefaultToolVersion : toolVersion.Trim();
            _signManifest = signManifest;
        }

        /// <summary>
        /// Archives sealed ledger segments strictly older than <paramref name="utcToday"/> (default UTC today)
        /// and at least <paramref name="archiveAfterDays"/> calendar days old. Live files are strictly copied,
        /// never moved or deleted.
        /// </summary>
        public async Task<WormArchiveRunResult> ArchiveEligibleSegmentsAsync(
            int archiveAfterDays,
            DateOnly? utcToday = null,
            bool includeAlreadyArchived = false,
            bool sealCompletedSegments = true,
            CancellationToken cancellationToken = default)
        {
            if (archiveAfterDays < 0 || archiveAfterDays > 36500)
            {
                throw new ArgumentOutOfRangeException(nameof(archiveAfterDays), archiveAfterDays,
                    "ArchiveAfterDays must be between 0 and 36500.");
            }

            if (string.Equals(_target.TargetKind, "directory", StringComparison.OrdinalIgnoreCase))
            {
                if (DirectoryWormArchiveTarget.IsSameOrInside(_target.TargetLocation, _ledgerDirectory) ||
                    DirectoryWormArchiveTarget.IsSameOrInside(_ledgerDirectory, _target.TargetLocation))
                {
                    return Fail("Archive target directory must be completely separate from the live ledger directory.");
                }
            }

            if (!Directory.Exists(_ledgerDirectory))
            {
                return Fail($"Ledger directory '{_ledgerDirectory}' does not exist.");
            }

            DateOnly today = utcToday ?? DateOnly.FromDateTime(DateTime.UtcNow);

            if (sealCompletedSegments)
            {
                var chainForSealing = new TamperProofLogChain(new TumLogOptions
                {
                    StorageDirectory = _ledgerDirectory,
                    LedgerHmacKey = _hmacKey
                });
                await chainForSealing.SealCompletedDayCheckpointsAsync(today, cancellationToken).ConfigureAwait(false);
            }

            var files = LedgerFileOrder.Sort(Directory.GetFiles(_ledgerDirectory, LedgerFileReader.FilePattern));
            if (files.Count == 0)
            {
                return new WormArchiveRunResult
                {
                    Succeeded = true,
                    Message = "No ledger segments found to archive."
                };
            }

            // Stream through every segment in chain order to verify integrity and capture exact chain state & seq bounds.
            string expectedPrev = TamperProofLogChain.GenesisHash;
            string rollingMerkle = TamperProofLogChain.GenesisHash;
            long globalSeq = 0;
            bool keyedSeen = false;
            bool anyKeyedInArchive = false;

            var eligible = new List<(string SourcePath, WormArchiveSegmentManifest Meta)>();
            int skippedAlreadyArchived = 0;
            int skippedActiveOrNotAged = 0;

            foreach (string filePath in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string fileName = Path.GetFileName(filePath);
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                    !LedgerFileOrder.TryParseDate(fileName, out DateOnly segmentDay))
                {
                    return Fail($"Unexpected or invalid ledger segment file name '{fileName}'.");
                }

                bool isCompletedPastDay = segmentDay < today;
                bool meetsAge = isCompletedPastDay && (today.DayNumber - segmentDay.DayNumber) >= archiveAfterDays;
                bool isSealed = isCompletedPastDay && TamperProofLogChain.HasValidSealedCheckpoint(filePath);

                // We must scan every prior segment (even non-eligible ones) to maintain accurate cumulative seq/prevHash/merkle.
                long fileLength = new FileInfo(filePath).Length;
                string segInitialPrev = expectedPrev;
                string segInitialMerkle = rollingMerkle;
                long segFirstSeq = globalSeq + 1;
                long segCount = 0;
                DateTimeOffset? segFirstTs = null;
                DateTimeOffset? segLastTs = null;
                string segFirstHash = string.Empty;
                string segLastHash = expectedPrev;
                bool segHasKeyed = false;

                using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    var lineStream = new MemoryStream(4096);
                    var chunk = new byte[64 * 1024];
                    int read;
                    while ((read = await fs.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        sha256.AppendData(chunk, 0, read);
                        int start = 0;
                        for (int i = 0; i < read; i++)
                        {
                            if (chunk[i] != (byte)'\n')
                            {
                                continue;
                            }

                            lineStream.Write(chunk, start, i - start);
                            if (!ProcessLine(lineStream.GetBuffer(), (int)lineStream.Length, fileName, ref expectedPrev, ref rollingMerkle, ref globalSeq, ref keyedSeen, ref segCount, ref segFirstTs, ref segLastTs, ref segFirstHash, ref segLastHash, ref segHasKeyed, out string? error))
                            {
                                return Fail(error!);
                            }

                            lineStream.SetLength(0);
                            start = i + 1;
                        }

                        if (start < read)
                        {
                            lineStream.Write(chunk, start, read - start);
                        }
                    }

                    if (lineStream.Length > 0)
                    {
                        if (!ProcessLine(lineStream.GetBuffer(), (int)lineStream.Length, fileName, ref expectedPrev, ref rollingMerkle, ref globalSeq, ref keyedSeen, ref segCount, ref segFirstTs, ref segLastTs, ref segFirstHash, ref segLastHash, ref segHasKeyed, out string? error))
                        {
                            return Fail(error!);
                        }
                    }
                }

                string fileSha256 = Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();

                if (!isCompletedPastDay || !meetsAge || !isSealed)
                {
                    skippedActiveOrNotAged++;
                    continue;
                }

                if (!includeAlreadyArchived &&
                    await _target.IsSegmentArchivedAsync(fileName, fileLength, fileSha256, cancellationToken).ConfigureAwait(false))
                {
                    skippedAlreadyArchived++;
                    continue;
                }

                anyKeyedInArchive |= segHasKeyed;
                eligible.Add((filePath, new WormArchiveSegmentManifest
                {
                    FileName = fileName,
                    SegmentDateUtc = segmentDay.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    SizeBytes = fileLength,
                    Sha256 = fileSha256,
                    RecordCount = segCount,
                    FirstRecordSeq = segCount > 0 ? segFirstSeq : 0,
                    LastRecordSeq = segCount > 0 ? globalSeq : 0,
                    FirstRecordTimestampUtc = segFirstTs,
                    LastRecordTimestampUtc = segLastTs,
                    InitialPreviousEntryHash = segInitialPrev,
                    InitialMerkleRoot = segInitialMerkle,
                    FirstEntryHash = segFirstHash,
                    LastEntryHash = segLastHash,
                    MerkleRoot = rollingMerkle
                }));
            }

            if (eligible.Count == 0)
            {
                return new WormArchiveRunResult
                {
                    Succeeded = true,
                    SkippedAlreadyArchivedCount = skippedAlreadyArchived,
                    SkippedActiveOrNotAgedCount = skippedActiveOrNotAged,
                    Message = skippedAlreadyArchived > 0
                        ? $"All eligible aged segments ({skippedAlreadyArchived}) are already archived."
                        : "No aged, sealed segments met the archive policy threshold."
                };
            }

            // Ensure selected segments form a contiguous chain slice so the bundle verifies as one unbroken chain.
            for (int i = 1; i < eligible.Count; i++)
            {
                var prevSeg = eligible[i - 1].Meta;
                var currSeg = eligible[i].Meta;
                if (!string.Equals(currSeg.InitialPreviousEntryHash, prevSeg.LastEntryHash, StringComparison.Ordinal) ||
                    (prevSeg.RecordCount > 0 && currSeg.RecordCount > 0 && currSeg.FirstRecordSeq != prevSeg.LastRecordSeq + 1))
                {
                    return Fail($"Eligible archive segments '{prevSeg.FileName}' and '{currSeg.FileName}' are not contiguous in the WORM chain.");
                }
            }

            var firstSeg = eligible[0].Meta;
            var lastSeg = eligible[^1].Meta;
            long totalRecords = eligible.Sum(e => e.Meta.RecordCount);
            long totalBytes = eligible.Sum(e => e.Meta.SizeBytes);

            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
            string archiveId = FormattableString.Invariant($"archive-{nowUtc:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..8]}");

            var manifest = new WormArchiveManifest
            {
                SchemaVersion = WormArchiveManifest.CurrentSchemaVersion,
                ArchiveId = archiveId,
                CreatedAtUtc = nowUtc,
                TenantId = _tenantId,
                ArchiveToolVersion = _toolVersion,
                HashMode = anyKeyedInArchive ? "hmac-sha256" : "sha256",
                InitialPreviousEntryHash = firstSeg.InitialPreviousEntryHash,
                InitialMerkleRoot = firstSeg.InitialMerkleRoot,
                ChainHeadHash = lastSeg.LastEntryHash,
                MerkleRoot = lastSeg.MerkleRoot,
                TotalRecordCount = totalRecords,
                FirstRecordSeq = totalRecords > 0 ? eligible.First(e => e.Meta.RecordCount > 0).Meta.FirstRecordSeq : 0,
                LastRecordSeq = totalRecords > 0 ? eligible.Last(e => e.Meta.RecordCount > 0).Meta.LastRecordSeq : 0,
                FirstRecordTimestampUtc = eligible.FirstOrDefault(e => e.Meta.FirstRecordTimestampUtc.HasValue).Meta?.FirstRecordTimestampUtc,
                LastRecordTimestampUtc = eligible.LastOrDefault(e => e.Meta.LastRecordTimestampUtc.HasValue).Meta?.LastRecordTimestampUtc,
                Segments = eligible.Select(e => e.Meta).ToList()
            };

            manifest.ManifestSha256 = manifest.ComputeManifestSha256();
            if (_signManifest != null)
            {
                var sig = _signManifest(Encoding.UTF8.GetBytes(manifest.ComputeCanonicalPayload()));
                manifest.SignedByKeyId = sig.KeyId;
                manifest.SignatureAlgorithm = sig.Algorithm;
                manifest.PublicKeySpkiBase64 = sig.PublicKeySpkiBase64;
                manifest.ManifestSignatureBase64 = sig.SignatureBase64;
            }

            var copyPlan = eligible
                .Select(e => (e.SourcePath, e.Meta.FileName, e.Meta.Sha256))
                .ToList();

            string manifestPath = await _target.WriteArchiveBundleAsync(archiveId, copyPlan, manifest, cancellationToken).ConfigureAwait(false);

            return new WormArchiveRunResult
            {
                Succeeded = true,
                ArchiveId = archiveId,
                ManifestPath = manifestPath,
                ArchivedSegmentCount = eligible.Count,
                SkippedAlreadyArchivedCount = skippedAlreadyArchived,
                SkippedActiveOrNotAgedCount = skippedActiveOrNotAged,
                TotalRecordCount = totalRecords,
                TotalBytesCopied = totalBytes,
                Manifest = manifest,
                Message = $"Archived {eligible.Count} sealed segment(s) ({totalRecords} record(s), {totalBytes} bytes) to '{archiveId}'. Live ledger segments remain untouched."
            };
        }

        private bool ProcessLine(
            byte[] buffer,
            int length,
            string fileName,
            ref string expectedPrev,
            ref string rollingMerkle,
            ref long globalSeq,
            ref bool keyedSeen,
            ref long segCount,
            ref DateTimeOffset? segFirstTs,
            ref DateTimeOffset? segLastTs,
            ref string segFirstHash,
            ref string segLastHash,
            ref bool segHasKeyed,
            out string? error)
        {
            error = null;
            ReadOnlySpan<byte> span = buffer.AsSpan(0, length);
            // Strip UTF-8 BOM only if present at line start.
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            span = span.TrimEnd((byte)'\r');
            if (span.IsEmpty || IsAsciiWhitespace(span))
            {
                return true;
            }

            TumLogEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize(span, TumLogJsonSerializerContext.Default.TumLogEntry);
            }
            catch (JsonException)
            {
                error = $"Refusing to archive: corrupt JSON record detected in '{fileName}'.";
                return false;
            }

            if (entry == null)
            {
                error = $"Refusing to archive: null JSON record detected in '{fileName}'.";
                return false;
            }

            if (!TamperProofLogChain.TryComputeEntryHash(entry, _hmacKey, out string computedHash) ||
                !string.Equals(computedHash, entry.TamperProofHash, StringComparison.Ordinal))
            {
                error = $"Refusing to archive: entry hash verification failed in '{fileName}' (LogId={entry.LogId}).";
                return false;
            }

            if (!string.Equals(entry.PreviousEntryHash, expectedPrev, StringComparison.Ordinal))
            {
                error = $"Refusing to archive: previous-entry hash chain break in '{fileName}' (LogId={entry.LogId}).";
                return false;
            }

            string nextMerkle = TamperProofLogChain.ComputeMerkleNode(rollingMerkle, entry.TamperProofHash);
            if (!string.Equals(entry.MerkleRoot, nextMerkle, StringComparison.Ordinal))
            {
                error = $"Refusing to archive: Merkle root mismatch in '{fileName}' (LogId={entry.LogId}).";
                return false;
            }

            if (entry.HashVersion == TamperProofLogChain.KeyedHashVersion)
            {
                keyedSeen = true;
                segHasKeyed = true;
            }
            else if (keyedSeen)
            {
                error = $"Refusing to archive: keyed hash version downgrade detected in '{fileName}' (LogId={entry.LogId}).";
                return false;
            }

            rollingMerkle = nextMerkle;
            expectedPrev = entry.TamperProofHash;
            globalSeq++;
            segCount++;
            segFirstTs ??= entry.TimestampUtc;
            segLastTs = entry.TimestampUtc;
            if (string.IsNullOrEmpty(segFirstHash))
            {
                segFirstHash = entry.TamperProofHash;
            }

            segLastHash = entry.TamperProofHash;
            return true;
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

        private static WormArchiveRunResult Fail(string message) => new()
        {
            Succeeded = false,
            Message = message
        };
    }
}
