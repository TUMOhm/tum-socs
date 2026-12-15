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
    /// Enforces path traversal protection, symlink-aware isolation, copy-only source semantics,
    /// and atomic temp-fsync-move writes.
    /// </summary>
    public sealed partial class DirectoryWormArchiveTarget : IWormArchiveTarget
    {
        private const int MaxSymlinkResolutionHops = 40;

        [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
        private static partial Regex ArchiveIdPattern();

        private readonly string _rootDirectory;
        private readonly string? _durableBase;
        private readonly Action<string> _flushDirectory;
        private readonly IReadOnlyList<byte[]> _trustedPublicKeysSpki;
        private readonly bool _requireTrustedManifestSignature;
        private readonly WormDrDrillRunner _evidenceVerifier;
        private readonly string? _expectedTenantId;

        /// <param name="rootDirectory">Archive root.</param>
        /// <param name="flushDirectory">Commits a directory's entries to disk; defaults to <see cref="DirectoryDurability.Flush(string)"/>.</param>
        /// <param name="durableBase">
        /// The root or one of its ancestors (for example the configured archive directory above a tenant's
        /// <c>tenants/acme</c> root). Every directory entry from the root up to and including the base's own name is
        /// re-committed before publication or purge evidence is trusted, so a retry after an unconfirmed flush cannot
        /// rely on a name that is visible but not on disk. When omitted, only the root's own name is re-committed.
        /// </param>
        /// <param name="trustedPublicKeysSpki">
        /// Trusted custody public keys (SPKI). Together with <paramref name="requireTrustedManifestSignature"/> this is
        /// the manifest trust policy the DR drill applies; a bundle the drill would refuse never authorizes a purge.
        /// </param>
        /// <param name="requireTrustedManifestSignature">When true, an unsigned manifest is not evidence of archival.</param>
        /// <param name="hmacKey">
        /// The ledger HMAC key. Archive evidence verifies every archived record exactly as the DR drill does, and a keyed
        /// (v3) record cannot be verified without it, so a target without the key never treats a keyed bundle as evidence.
        /// </param>
        /// <param name="tenantId">
        /// When given, only a bundle whose manifest declares this tenant is evidence of archival, so another tenant's
        /// bundle restored into this root cannot authorize a purge here.
        /// </param>
        public DirectoryWormArchiveTarget(
            string rootDirectory,
            Action<string>? flushDirectory = null,
            string? durableBase = null,
            IReadOnlyCollection<byte[]>? trustedPublicKeysSpki = null,
            bool requireTrustedManifestSignature = false,
            byte[]? hmacKey = null,
            string? tenantId = null)
        {
            _evidenceVerifier = new WormDrDrillRunner(hmacKey);
            _expectedTenantId = tenantId == null ? null : (string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId);
            _trustedPublicKeysSpki = trustedPublicKeysSpki != null
                ? trustedPublicKeysSpki.Where(static k => k is { Length: > 0 }).Select(static k => (byte[])k.Clone()).ToList()
                : new List<byte[]>();
            _requireTrustedManifestSignature = requireTrustedManifestSignature;

            if (string.IsNullOrWhiteSpace(rootDirectory))
            {
                throw new ArgumentException("Archive root directory is required.", nameof(rootDirectory));
            }

            _rootDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
            if (durableBase != null)
            {
                _durableBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(durableBase));
                if (!IsLexicallySameOrInside(_rootDirectory, _durableBase))
                {
                    throw new ArgumentException("The durable base must be the archive root or one of its ancestors.", nameof(durableBase));
                }
            }

            string resolvedRoot = ResolveFilesystemPath(_rootDirectory);
            StorageClassification = IsNetworkSharePath(resolvedRoot)
                ? WormArchiveStorageClassification.MutableBackup
                : WormArchiveStorageClassification.LocalFilesystem;
            _flushDirectory = flushDirectory ?? (IsNetworkShareMount
                ? static dir => DirectoryDurability.Flush(dir, allowUnsupportedNetworkShareFsync: true)
                : DirectoryDurability.Flush);
        }

        public const string MutableBackupLabel = "Mutable Backup";
        public const string LocalFilesystemLabel = "Local Filesystem";

        /// <summary>
        /// Durability and immutability classification of this directory target.
        /// Mounted SMB/CIFS/NFS network shares are explicitly classified as <see cref="WormArchiveStorageClassification.MutableBackup"/>
        /// per EI-VS Rule 1 because they lack native WORM Object Lock guarantees.
        /// </summary>
        public WormArchiveStorageClassification StorageClassification { get; }

        /// <summary>True when the archive root resides on a mounted network share (SMB/CIFS/NFS).</summary>
        public bool IsNetworkShareMount => StorageClassification == WormArchiveStorageClassification.MutableBackup;

        /// <summary>Explicit EI-VS classification label (<c>Mutable Backup</c> for network shares, <c>Local Filesystem</c> otherwise).</summary>
        public string StorageClassificationLabel
            => IsNetworkShareMount ? MutableBackupLabel : LocalFilesystemLabel;

        /// <summary>
        /// Detects whether <paramref name="path"/> resides on a mounted network share (SMB/CIFS/NFS).
        /// </summary>
        internal static bool IsNetworkSharePath(string path, Func<string>? linuxMountsReader = null)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return false;
            }

            if (linuxMountsReader == null && OperatingSystem.IsWindows())
            {
                string candidate = ResolveFilesystemPath(path);
                if (candidate.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                bool isExtendedOrDeviceLocal =
                    candidate.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                    candidate.StartsWith(@"\\.\", StringComparison.Ordinal);

                if (!isExtendedOrDeviceLocal &&
                    (candidate.StartsWith(@"\\", StringComparison.Ordinal) ||
                     (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && uri.IsUnc)))
                {
                    return true;
                }

                try
                {
                    string driveQueryPath = candidate.StartsWith(@"\\?\", StringComparison.Ordinal)
                        ? candidate[4..]
                        : candidate;
                    string? root = Path.GetPathRoot(Path.GetFullPath(driveQueryPath));
                    if (!string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Network)
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
                {
                    // Fall back to false if drive metadata cannot be queried.
                }

                return false;
            }

            if (linuxMountsReader == null && !OperatingSystem.IsLinux())
            {
                return false;
            }

            try
            {
                string resolvedTarget = linuxMountsReader == null ? ResolveFilesystemPath(path) : path;
                string mountsContent = linuxMountsReader != null
                    ? linuxMountsReader()
                    : (File.Exists("/proc/mounts") ? File.ReadAllText("/proc/mounts") : string.Empty);

                if (string.IsNullOrEmpty(mountsContent))
                {
                    return false;
                }

                string normalizedPath = Path.TrimEndingDirectorySeparator(resolvedTarget.Replace('\\', '/'));
                if (string.IsNullOrEmpty(normalizedPath))
                {
                    normalizedPath = "/";
                }

                int bestLength = -1;
                string? bestFsType = null;

                foreach (string rawLine in mountsContent.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    string[] parts = rawLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 3)
                    {
                        continue;
                    }

                    string mountPoint = UnescapeLinuxMountField(parts[1]);
                    string normalizedMount = Path.TrimEndingDirectorySeparator(mountPoint);
                    if (string.IsNullOrEmpty(normalizedMount))
                    {
                        normalizedMount = "/";
                    }

                    bool matches = normalizedMount == "/"
                        ? normalizedPath.StartsWith('/')
                        : string.Equals(normalizedPath, normalizedMount, StringComparison.Ordinal) ||
                          normalizedPath.StartsWith(normalizedMount + "/", StringComparison.Ordinal);

                    if (matches && normalizedMount.Length > bestLength)
                    {
                        bestLength = normalizedMount.Length;
                        bestFsType = parts[2];
                    }
                }

                return bestFsType != null && IsNetworkFilesystemType(bestFsType);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static bool IsNetworkFilesystemType(string fsType)
            => fsType.Equals("cifs", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("smb3", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("smbfs", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("nfs", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("nfs4", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("fuse.sshfs", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("fuse.rclone", StringComparison.OrdinalIgnoreCase);

        private static string UnescapeLinuxMountField(string field)
            => field.Replace("\\040", " ", StringComparison.Ordinal)
                    .Replace("\\011", "\t", StringComparison.Ordinal)
                    .Replace("\\012", "\n", StringComparison.Ordinal)
                    .Replace("\\134", "\\", StringComparison.Ordinal);

        /// <summary>
        /// Creates the archive root (for example a new tenant's <c>tenants/acme</c>) and commits every directory it
        /// had to create, and every entry below the durable base, to its parent, top-down: a name is durable only once
        /// its parent is flushed.
        /// </summary>
        private void CreateRootDirectoryDurably()
        {
            // A retry re-commits the chain only from the durable base (or the root) down, and one parent above it. A directory
            // above that this target created and could not confirm would stay visible but never be flushed again, so the
            // topmost directory this target may create needs a parent that already exists.
            string top = _durableBase ?? _rootDirectory;
            if (!Directory.Exists(top) &&
                Path.GetDirectoryName(top) is { Length: > 0 } topParent &&
                !Directory.Exists(topParent))
            {
                throw new DirectoryNotFoundException(
                    $"The parent of the archive location '{top}' must already exist; create it first so every new directory entry can be made durable on retry.");
            }

            string? highestCreated = null;
            for (string? dir = _rootDirectory; !string.IsNullOrEmpty(dir) && !Directory.Exists(dir); dir = Path.GetDirectoryName(dir))
            {
                highestCreated = dir;
            }

            Directory.CreateDirectory(_rootDirectory);
            CommitRootAncestors(highestCreated);
        }

        /// <summary>
        /// Flushes, top-down, the parent of every directory from the root up to both <paramref name="highestCreated"/>
        /// and the durable base (just the root when none was given), and no further: an ancestor above both was
        /// neither created by this target nor named by it.
        /// </summary>
        private void CommitRootAncestors(string? highestCreated)
        {
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var parents = new Stack<string>();
            bool coveredCreated = highestCreated == null;
            bool coveredBase = _durableBase == null;
            for (string dir = _rootDirectory; ;)
            {
                if (Path.GetDirectoryName(dir) is not { Length: > 0 } parent)
                {
                    break;
                }

                parents.Push(parent);
                coveredCreated |= highestCreated != null && string.Equals(dir, highestCreated, cmp);
                coveredBase |= _durableBase != null && string.Equals(dir, _durableBase, cmp);
                if (coveredCreated && coveredBase)
                {
                    break;
                }

                dir = parent;
            }

            while (parents.TryPop(out string? parent))
            {
                _flushDirectory(parent);
            }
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

            return ArchiveIdPattern().IsMatch(archiveId);
        }

        /// <summary>
        /// Returns true if <paramref name="candidate"/> equals or lies inside <paramref name="directory"/>,
        /// comparing both lexical normalized paths and symlink-resolved filesystem paths (including existing
        /// ancestors when a target path has not been created yet).
        /// </summary>
        public static bool IsSameOrInside(string candidate, string directory)
        {
            if (IsLexicallySameOrInside(candidate, directory))
            {
                return true;
            }

            string resolvedCandidate = ResolveFilesystemPath(candidate);
            string resolvedDirectory = ResolveFilesystemPath(directory);
            return IsLexicallySameOrInside(resolvedCandidate, resolvedDirectory);
        }

        /// <summary>True only when <paramref name="candidate"/> still lies inside <paramref name="directory"/> after links are resolved.</summary>
        public static bool IsResolvedInside(string candidate, string directory)
            => IsLexicallySameOrInside(ResolveFilesystemPath(candidate), ResolveFilesystemPath(directory));

        /// <summary>
        /// Resolves filesystem symlinks/junctions along all existing path components, preserving any
        /// not-yet-created suffix segments relative to the resolved existing ancestor.
        /// </summary>
        public static string ResolveFilesystemPath(string path)
        {
            string full = Path.GetFullPath(path);
            int hops = 0;
            return ResolvePathCore(full, ref hops);
        }

        private static bool IsLexicallySameOrInside(string candidate, string directory)
        {
            string c = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate)) + Path.DirectorySeparatorChar;
            string d = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar;
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return c.StartsWith(d, cmp);
        }

        private static string ResolvePathCore(string fullPath, ref int hops)
        {
            string normalized = Path.GetFullPath(fullPath);
            string? root = Path.GetPathRoot(normalized);
            if (string.IsNullOrEmpty(root))
            {
                return normalized;
            }

            string remainder = normalized[root.Length..];
            if (string.IsNullOrEmpty(remainder))
            {
                return normalized;
            }

            string[] parts = remainder.Split(
                new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
                StringSplitOptions.RemoveEmptyEntries);

            string current = root;
            for (int i = 0; i < parts.Length; i++)
            {
                string next = Path.Combine(current, parts[i]);
                string? linkTarget = TryReadLinkTarget(next);
                if (linkTarget != null && hops < MaxSymlinkResolutionHops)
                {
                    hops++;
                    string targetPath = Path.IsPathRooted(linkTarget)
                        ? linkTarget
                        : Path.GetFullPath(Path.Combine(current, linkTarget));

                    // Reattach remaining suffix segments and continue resolving from the link target.
                    for (int j = i + 1; j < parts.Length; j++)
                    {
                        targetPath = Path.Combine(targetPath, parts[j]);
                    }

                    return ResolvePathCore(targetPath, ref hops);
                }

                current = next;
            }

            return Path.GetFullPath(current);
        }

        private static string? TryReadLinkTarget(string path)
        {
            try
            {
                var dirInfo = new DirectoryInfo(path);
                if (!string.IsNullOrEmpty(dirInfo.LinkTarget))
                {
                    return dirInfo.LinkTarget;
                }

                var fileInfo = new FileInfo(path);
                if (!string.IsNullOrEmpty(fileInfo.LinkTarget))
                {
                    return fileInfo.LinkTarget;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                // Fall back to lexical path if link inspection is unavailable.
            }

            return null;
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

            CreateRootDirectoryDurably();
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

                // Publication is reported only once the bundle's directory entries are on disk too.
                _flushDirectory(stagingDir);
                Directory.Move(stagingDir, bundleDir);
                try
                {
                    _flushDirectory(_rootDirectory);
                }
                catch
                {
                    Directory.Move(bundleDir, stagingDir); // unconfirmed: withdraw it so it cannot authorize a purge
                    throw;
                }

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
                if (dirName.StartsWith('.') ||
                    string.Equals(dirName, "tenants", StringComparison.OrdinalIgnoreCase) ||
                    !IsValidArchiveId(dirName))
                {
                    continue;
                }

                // The bundle must resolve inside the archive root and its manifest inside the bundle: a manifest reached
                // through a link to elsewhere in the root is not that bundle's, and the drill rejects it the same way.
                string manifestPath = Path.Combine(subDir, WormArchiveManifest.ManifestFileName);
                if (!File.Exists(manifestPath) ||
                    !IsResolvedInside(subDir, _rootDirectory) ||
                    !IsResolvedInside(manifestPath, subDir))
                {
                    continue;
                }

                try
                {
                    byte[] bytes = await File.ReadAllBytesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
                    var manifest = JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormArchiveManifest);
                    if (manifest != null &&
                        manifest.SchemaVersion == WormArchiveManifest.CurrentSchemaVersion &&
                        manifest.HasNonNullSegments() &&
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

        /// <summary>One archived copy of a segment: the bundle that declares it and the segment's manifest entry.</summary>
        internal readonly record struct ArchivedSegmentCandidate(string ArchiveId, WormArchiveSegmentManifest Segment);

        /// <summary>
        /// Pre-indexed manifest inventory for a single sweep so callers do not re-read every manifest per segment.
        /// A segment counts as archived only when its whole bundle is one the DR drill would pass, judged by the drill's
        /// own read-only verification (<see cref="WormDrDrillRunner.VerifyBundleReadOnlyAsync"/>): archive evidence and
        /// the drill share one decision, so they cannot drift apart.
        /// Invariant: no verdict outlives the call that produced it. Every authorization to delete a live segment is a
        /// fresh verification of the whole bundle (trust policy included) followed by an exact re-hash of the copy relied
        /// on, because file length and write time cannot prove that the bytes which were verified are still the bytes
        /// on disk. This costs one bundle scan per purged segment and is chosen over a cache that could be fooled.
        /// Boundary of the guarantee: the deleted segment's own archived copy was hashed byte for byte just before the
        /// unlink, so its data is held; what a mutable directory cannot promise is that a sibling stays intact after
        /// that check. Closing that needs immutable storage (object lock on the offsite copy), not a faster recheck,
        /// and a later drill reports the damaged bundle.
        /// Time boundary: the rehash proves the selected copy matched when it ran, not that it is still held at unlink
        /// (the purger scans the segment, writes the retention anchor and flushes the directory in between). The retention
        /// guarantee holds through deletion only when the storage that supplied this evidence keeps the verified copy
        /// available until then; object lock on a separate offsite copy does not protect the local copy the guard checked.
        /// A WORM or compliance claim also needs durability, tamper, clock, retention and recovery evidence beyond this check.
        /// </summary>
        internal sealed class DirectoryArchiveInventory
        {
            private readonly string _rootDirectory;
            private readonly Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>> _index;
            private readonly Dictionary<string, WormArchiveManifest> _bundles;
            private readonly WormDrDrillRunner _verifier;
            private readonly Func<WormArchiveManifest, bool> _manifestTrusted;

            private readonly Action<string> _flushDirectory;
            private readonly Action _commitRootAncestors;
            private readonly Action? _onBundleVerified;
            private readonly Dictionary<string, bool> _sweepBundleVerdicts = new(StringComparer.Ordinal);

            public DirectoryArchiveInventory(
                string rootDirectory,
                Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>> index,
                Dictionary<string, WormArchiveManifest> bundles,
                WormDrDrillRunner verifier,
                Func<WormArchiveManifest, bool> manifestTrusted,
                Action<string> flushDirectory,
                Action commitRootAncestors,
                Action? onBundleVerified = null)
            {
                _onBundleVerified = onBundleVerified;
                _flushDirectory = flushDirectory;
                _commitRootAncestors = commitRootAncestors;
                _rootDirectory = rootDirectory;
                _index = index;
                _bundles = bundles;
                _verifier = verifier;
                _manifestTrusted = manifestTrusted;
            }

            /// <summary>
            /// Deletion authorization: every call verifies the whole bundle afresh and re-hashes the copy relied on.
            /// </summary>
            public Task<bool> IsSegmentArchivedAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                CancellationToken cancellationToken)
                => IsSegmentArchivedCoreAsync(fileName, sizeBytes, sha256, reuseSweepVerdicts: false, cancellationToken);

            /// <summary>
            /// Archive-sweep duplicate detection: a bundle is verified at most once per inventory (one sweep), because a
            /// skip only avoids writing a second copy and deletes nothing. A bundle that degrades mid-sweep is found by
            /// the next sweep, and deletion never relies on this verdict (see <see cref="IsSegmentArchivedAsync"/>).
            /// </summary>
            public Task<bool> IsSegmentAlreadyArchivedForSweepAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                CancellationToken cancellationToken)
                => IsSegmentArchivedCoreAsync(fileName, sizeBytes, sha256, reuseSweepVerdicts: true, cancellationToken);

            private async Task<bool> IsSegmentArchivedCoreAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                bool reuseSweepVerdicts,
                CancellationToken cancellationToken)
            {
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                    sizeBytes < 0 ||
                    string.IsNullOrWhiteSpace(sha256))
                {
                    return false;
                }

                var key = (fileName, sizeBytes, sha256.ToLowerInvariant());
                if (!_index.TryGetValue(key, out var candidates))
                {
                    return false;
                }

                foreach (var candidate in candidates)
                {
                    if (!await IsBundleRecoverableAsync(candidate.ArchiveId, reuseSweepVerdicts, cancellationToken).ConfigureAwait(false))
                    {
                        continue;
                    }

                    try
                    {
                        string bundleDir = ResolveContainedPath(_rootDirectory, candidate.ArchiveId);

                        // A bundle's earlier verdict says nothing about this file now: the bytes about to be relied on
                        // are read again, so a segment that vanished or changed since a sibling was checked is refused.
                        if (!await ArchivedFileStillMatchesAsync(bundleDir, candidate.Segment.FileName, sizeBytes, key.Item3, cancellationToken).ConfigureAwait(false))
                        {
                            continue;
                        }

                        // Readable now is not enough to delete the live copy: the entries must survive a crash.
                        _flushDirectory(bundleDir);
                        _flushDirectory(_rootDirectory);
                        _commitRootAncestors(); // the root's own name, e.g. a tenant root, up to the durable base
                        return true;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                    {
                        // Fail closed: try another candidate, else report not archived.
                    }
                }

                return false;
            }

            private static async Task<bool> ArchivedFileStillMatchesAsync(
                string bundleDir,
                string segmentFileName,
                long sizeBytes,
                string sha256,
                CancellationToken cancellationToken)
            {
                string archivedFile = ResolveContainedPath(bundleDir, segmentFileName);
                return File.Exists(archivedFile) &&
                       IsResolvedInside(archivedFile, bundleDir) &&
                       new FileInfo(archivedFile).Length == sizeBytes &&
                       string.Equals(
                           await ComputeFileSha256Async(archivedFile, cancellationToken).ConfigureAwait(false),
                           sha256,
                           StringComparison.OrdinalIgnoreCase);
            }

            private async Task<bool> IsBundleRecoverableAsync(string archiveId, bool reuseSweepVerdicts, CancellationToken cancellationToken)
            {
                if (reuseSweepVerdicts && _sweepBundleVerdicts.TryGetValue(archiveId, out bool known))
                {
                    return known;
                }

                bool recoverable = await VerifyBundleNowAsync(archiveId, cancellationToken).ConfigureAwait(false);
                if (reuseSweepVerdicts)
                {
                    _sweepBundleVerdicts[archiveId] = recoverable;
                }

                return recoverable;
            }

            private async Task<bool> VerifyBundleNowAsync(string archiveId, CancellationToken cancellationToken)
            {
                if (!_bundles.TryGetValue(archiveId, out var indexed))
                {
                    return false;
                }

                try
                {
                    string bundleDir = ResolveContainedPath(_rootDirectory, archiveId);
                    if (!Directory.Exists(bundleDir) || !IsResolvedInside(bundleDir, _rootDirectory))
                    {
                        return false;
                    }

                    // The manifest that is verified is the one on disk now, it must be the one that was indexed, and it
                    // must satisfy the trust policy now: its signature is not covered by the digest, so a swapped
                    // signature leaves the digest intact.
                    string manifestPath = ResolveContainedPath(bundleDir, WormArchiveManifest.ManifestFileName);
                    if (!File.Exists(manifestPath) || !IsResolvedInside(manifestPath, bundleDir))
                    {
                        return false;
                    }

                    byte[] bytes = await File.ReadAllBytesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
                    var onDisk = JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormArchiveManifest);
                    if (onDisk == null ||
                        !string.Equals(onDisk.ManifestSha256, indexed.ManifestSha256, StringComparison.OrdinalIgnoreCase) ||
                        !onDisk.VerifyManifestSha256() ||
                        !_manifestTrusted(onDisk))
                    {
                        return false;
                    }

                    _onBundleVerified?.Invoke();
                    return await _verifier.VerifyBundleReadOnlyAsync(bundleDir, onDisk, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or ArgumentException)
                {
                    return false;
                }
            }
        }

        private long _bundleVerifications;

        /// <summary>How many whole-bundle verifications this target has run (a cost counter for tests and diagnostics).</summary>
        internal long BundleVerificationCount => Interlocked.Read(ref _bundleVerifications);

        internal async Task<DirectoryArchiveInventory> LoadInventoryAsync(CancellationToken cancellationToken = default)
        {
            var manifests = await ListManifestsAsync(cancellationToken).ConfigureAwait(false);
            var index = new Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>>();
            var bundles = new Dictionary<string, WormArchiveManifest>(StringComparer.Ordinal);

            foreach (var manifest in manifests)
            {
                if (!manifest.HasValidStructure() ||
                    !ManifestSatisfiesTrustPolicy(manifest) ||
                    (_expectedTenantId != null &&
                     !string.Equals(string.IsNullOrWhiteSpace(manifest.TenantId) ? "default" : manifest.TenantId, _expectedTenantId, StringComparison.Ordinal)))
                {
                    continue;
                }

                foreach (var seg in manifest.Segments)
                {
                    if (string.IsNullOrWhiteSpace(seg.Sha256))
                    {
                        continue;
                    }

                    var key = (seg.FileName, seg.SizeBytes, seg.Sha256.ToLowerInvariant());
                    if (!index.TryGetValue(key, out var candidates))
                    {
                        candidates = new List<ArchivedSegmentCandidate>(1);
                        index[key] = candidates;
                    }

                    candidates.Add(new ArchivedSegmentCandidate(manifest.ArchiveId, seg));
                }

                bundles[manifest.ArchiveId] = manifest;
            }

            return new DirectoryArchiveInventory(_rootDirectory, index, bundles, _evidenceVerifier, ManifestSatisfiesTrustPolicy, _flushDirectory, () => CommitRootAncestors(null),
                () => Interlocked.Increment(ref _bundleVerifications));
        }

        /// <summary>
        /// The same manifest trust decision the DR drill makes under this target's policy: a signature that is present
        /// must verify (and, with trusted keys configured, verify under one of them); an unsigned manifest is accepted
        /// only where the policy does not require a trusted signature.
        /// </summary>
        private bool ManifestSatisfiesTrustPolicy(WormArchiveManifest manifest)
            => WormDrDrillRunner.ManifestSatisfiesTrustPolicy(manifest, _trustedPublicKeysSpki, _requireTrustedManifestSignature);

        public async Task<bool> IsSegmentArchivedAsync(
            string fileName,
            long sizeBytes,
            string sha256,
            CancellationToken cancellationToken = default)
        {
            var inventory = await LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
            return await inventory.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
        }

        public Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, CancellationToken cancellationToken = default)
        {
            if (!IsValidArchiveId(archiveId))
            {
                throw new ArgumentException($"Invalid archive identifier '{archiveId}'.", nameof(archiveId));
            }

            string bundleDir = ResolveContainedPath(_rootDirectory, archiveId);
            if (!Directory.Exists(bundleDir) || !IsResolvedInside(bundleDir, _rootDirectory))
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
        /// never moved or deleted. By default a segment that is not sealed is never copied. With
        /// <paramref name="bundleUnsealedTail"/>, trailing segments that were never sealed (no checkpoint sidecar at all;
        /// one that exists but does not match is a discrepancy and still refuses) are bundled in a range whose manifest
        /// says <c>TailSealed = false</c>: such a bundle is reported as unverified at its end by a drill and is never
        /// purge evidence.
        /// </summary>
        public async Task<WormArchiveRunResult> ArchiveEligibleSegmentsAsync(
            int archiveAfterDays,
            DateOnly? utcToday = null,
            bool includeAlreadyArchived = false,
            bool sealCompletedSegments = true,
            CancellationToken cancellationToken = default,
            Func<DateOnly, CancellationToken, Task<int>>? externalSealer = null,
            bool bundleUnsealedTail = false)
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

            // Shared with chain verification, exclusive of retention purge: from the sealing scan and the file and anchor
            // snapshot through the last source copy, a purge cannot delete a segment this run has listed. Nothing below
            // may wait on the gate again (a queued purge would block that second entry while this one holds it); the
            // sealers do not take it.
            using var purgeLease = await LedgerPurgeGate.For(_ledgerDirectory).EnterVerifyAsync(cancellationToken).ConfigureAwait(false);

            if (sealCompletedSegments)
            {
                if (externalSealer != null)
                {
                    await externalSealer(today, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    var chainForSealing = new TamperProofLogChain(new TumLogOptions
                    {
                        StorageDirectory = _ledgerDirectory,
                        LedgerHmacKey = _hmacKey
                    });
                    await chainForSealing.SealCompletedDayCheckpointsAsync(today, cancellationToken).ConfigureAwait(false);
                }
            }

            var files = LedgerFileOrder.Sort(Directory.GetFiles(_ledgerDirectory, LedgerFileReader.FilePattern));

            // Invariant: the anchor is validated before any "nothing to do" outcome, so a ledger whose live segments were
            // all purged still reports a corrupt anchor instead of a clean no-op.
            if (!WormRetentionAnchorStore.TryLoadAnchor(_ledgerDirectory, _hmacKey, out var retentionAnchor, out bool anchorCorrupt) || anchorCorrupt)
            {
                return Fail("Refusing to archive: retention purge anchor is corrupt or failed integrity verification.");
            }

            if (files.Count == 0)
            {
                return new WormArchiveRunResult
                {
                    Succeeded = true,
                    Message = "No ledger segments found to archive."
                };
            }

            if (!WormRetentionAnchorStore.ResolveStartBoundary(
                    retentionAnchor,
                    files,
                    out string expectedPrev,
                    out string rollingMerkle,
                    out long globalSeq,
                    out bool keyedSeen))
            {
                return Fail("Refusing to archive: live ledger segments are inconsistent with the trusted retention purge anchor.");
            }

            // Validate segment names/dates up front and locate the last age-eligible completed day so we never
            // open or scan today's active in-flight append file (or younger ineligible trailing segments).
            var parsedFiles = new List<(string FilePath, string FileName, DateOnly SegmentDay)>(files.Count);
            int lastCandidateIndex = -1;
            for (int idx = 0; idx < files.Count; idx++)
            {
                string filePath = files[idx];
                string fileName = Path.GetFileName(filePath);
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                    !LedgerFileOrder.TryParseDate(fileName, out DateOnly segmentDay))
                {
                    return Fail($"Unexpected or invalid ledger segment file name '{fileName}'.");
                }

                parsedFiles.Add((filePath, fileName, segmentDay));
                bool isCompletedPastDay = segmentDay < today;
                bool meetsAge = isCompletedPastDay && (today.DayNumber - segmentDay.DayNumber) >= archiveAfterDays;
                if (meetsAge)
                {
                    lastCandidateIndex = idx;
                }
            }

            if (lastCandidateIndex < 0)
            {
                return new WormArchiveRunResult
                {
                    Succeeded = true,
                    SkippedActiveOrNotAgedCount = parsedFiles.Count,
                    Message = "No aged, sealed segments met the archive policy threshold."
                };
            }

            // Load archive inventory once per sweep when targeting a directory or S3 archive.
            DirectoryWormArchiveTarget.DirectoryArchiveInventory? archiveInventory = null;
            S3WormArchiveTarget.S3ArchiveInventory? s3Inventory = null;
            if (!includeAlreadyArchived)
            {
                if (_target is DirectoryWormArchiveTarget dirTarget)
                {
                    archiveInventory = await dirTarget.LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
                }
                else if (_target is S3WormArchiveTarget s3Target)
                {
                    s3Inventory = await s3Target.LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            var eligible = new List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)>();
            var unsealedEligible = new List<string>();
            var unsealedTailNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int skippedAlreadyArchived = 0;
            int skippedActiveOrNotAged = parsedFiles.Count - (lastCandidateIndex + 1);
            // Newest age-eligible segment that carries a valid seal, whether or not it is archived already: a sealed
            // successor vouches for everything before it either way.
            string? lastSealedFileName = null;

            // Stream through segments up to lastCandidateIndex in chain order to verify integrity and capture exact chain state & seq bounds.
            for (int idx = 0; idx <= lastCandidateIndex; idx++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (filePath, fileName, segmentDay) = parsedFiles[idx];

                bool isCompletedPastDay = segmentDay < today;
                bool meetsAge = isCompletedPastDay && (today.DayNumber - segmentDay.DayNumber) >= archiveAfterDays;
                bool isSealed = isCompletedPastDay && TamperProofLogChain.HasValidSealedCheckpoint(filePath);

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
                    long fileOffset = 0;
                    long lineStartOffset = 0;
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

                            await lineStream.WriteAsync(chunk.AsMemory(start, i - start), cancellationToken).ConfigureAwait(false);
                            if (!ProcessLine(lineStream.GetBuffer(), (int)lineStream.Length, lineStartOffset, fileName, ref expectedPrev, ref rollingMerkle, ref globalSeq, ref keyedSeen, ref segCount, ref segFirstTs, ref segLastTs, ref segFirstHash, ref segLastHash, ref segHasKeyed, out string? error))
                            {
                                return Fail(error!);
                            }

                            lineStream.SetLength(0);
                            lineStartOffset = fileOffset + i + 1;
                            start = i + 1;
                        }

                        if (start < read)
                        {
                            await lineStream.WriteAsync(chunk.AsMemory(start, read - start), cancellationToken).ConfigureAwait(false);
                        }

                        fileOffset += read;
                    }

                    if (lineStream.Length > 0)
                    {
                        if (!ProcessLine(lineStream.GetBuffer(), (int)lineStream.Length, lineStartOffset, fileName, ref expectedPrev, ref rollingMerkle, ref globalSeq, ref keyedSeen, ref segCount, ref segFirstTs, ref segLastTs, ref segFirstHash, ref segLastHash, ref segHasKeyed, out string? error))
                        {
                            return Fail(error!);
                        }
                    }
                }

                string fileSha256 = Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();

                if (!isCompletedPastDay || !meetsAge)
                {
                    skippedActiveOrNotAged++;
                    continue;
                }

                bool unsealedTail = false;
                if (!isSealed)
                {
                    if (bundleUnsealedTail && !TamperProofLogChain.HasCheckpointSidecar(filePath))
                    {
                        // A segment the committed anchor says was purged is replayed from the prior boundary; one that no
                        // longer ends where the anchor recorded lost records, which no tail marker may present as merely unsealed.
                        if (retentionAnchor != null &&
                            WormRetentionAnchorStore.IsPendingUnlinkFile(retentionAnchor, filePath) &&
                            !WormRetentionAnchorStore.EndsAtCommittedAnchor(retentionAnchor, globalSeq, expectedPrev, rollingMerkle))
                        {
                            return Fail($"Refusing to archive '{fileName}': it does not end where the committed retention anchor recorded.");
                        }

                        unsealedTail = true;
                    }
                    else
                    {
                        if (sealCompletedSegments)
                        {
                            unsealedEligible.Add(fileName);
                        }
                        else
                        {
                            skippedActiveOrNotAged++;
                        }

                        continue;
                    }
                }
                else if (!TamperProofLogChain.CheckpointMatchesScan(filePath, expectedPrev, rollingMerkle, globalSeq))
                {
                    // The seal records what this file held when it was completed: a scan that ends elsewhere (for example a
                    // same-length file that lost its last record) must not be archived as if it were that history.
                    return Fail($"Refusing to archive '{fileName}': its records do not match its sealed checkpoint.");
                }

                if (isSealed)
                {
                    lastSealedFileName = fileName;
                }

                if (!includeAlreadyArchived)
                {
                    bool alreadyArchived = archiveInventory != null
                        ? await archiveInventory.IsSegmentAlreadyArchivedForSweepAsync(fileName, fileLength, fileSha256, cancellationToken).ConfigureAwait(false)
                        : s3Inventory != null
                            ? await s3Inventory.IsSegmentAlreadyArchivedForSweepAsync(fileName, fileLength, fileSha256, cancellationToken).ConfigureAwait(false)
                            : await _target.IsSegmentArchivedAsync(fileName, fileLength, fileSha256, cancellationToken).ConfigureAwait(false);

                    if (alreadyArchived)
                    {
                        skippedAlreadyArchived++;
                        continue;
                    }
                }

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
                }, segHasKeyed));
                if (unsealedTail)
                {
                    unsealedTailNames.Add(fileName);
                }
            }

            // Only a trailing run can be an unsealed tail: a sealed segment after an unsealed one vouches for it through
            // the chain, which this run does not rely on, so such a segment stays an unsealed failure as without the option.
            bool sealedAfter = false;
            for (int i = eligible.Count - 1; i >= 0; i--)
            {
                string name = eligible[i].Meta.FileName;
                if (!unsealedTailNames.Contains(name))
                {
                    sealedAfter = true;
                }
                else if (sealedAfter ||
                         (lastSealedFileName != null && LedgerFileOrder.Comparer.Compare(lastSealedFileName, name) > 0))
                {
                    unsealedTailNames.Remove(name);
                    unsealedEligible.Add(name);
                    eligible.RemoveAt(i);
                }
            }

            unsealedEligible.Sort(LedgerFileOrder.Comparer);

            if (eligible.Count == 0)
            {
                if (unsealedEligible.Count > 0)
                {
                    return new WormArchiveRunResult
                    {
                        Succeeded = false,
                        SkippedAlreadyArchivedCount = skippedAlreadyArchived,
                        SkippedActiveOrNotAgedCount = skippedActiveOrNotAged,
                        UnsealedEligibleSegments = unsealedEligible,
                        Message = $"Failed to seal {unsealedEligible.Count} eligible segment(s) before archiving: {string.Join(", ", unsealedEligible)}."
                    };
                }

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

            // Split selected segments into maximal contiguous ranges so disjoint ranges publish separate valid bundles.
            var ranges = SplitIntoContiguousRanges(eligible);

            var publishedIds = new List<string>(ranges.Count);
            string? lastManifestPath = null;
            WormArchiveManifest? lastManifest = null;
            long grandTotalRecords = 0;
            long grandTotalBytes = 0;
            int grandTotalSegments = 0;

            foreach (var range in ranges)
            {
                var firstSeg = range[0].Meta;
                var lastSeg = range[^1].Meta;
                long rangeRecords = range.Sum(e => e.Meta.RecordCount);
                long rangeBytes = range.Sum(e => e.Meta.SizeBytes);
                bool rangeHasKeyed = range.Any(e => e.HasKeyed);

                DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
                string archiveId = FormattableString.Invariant($"archive-{nowUtc:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..8]}");

                var manifest = new WormArchiveManifest
                {
                    SchemaVersion = WormArchiveManifest.CurrentSchemaVersion,
                    ArchiveId = archiveId,
                    CreatedAtUtc = nowUtc,
                    TenantId = _tenantId,
                    ArchiveToolVersion = _toolVersion,
                    HashMode = rangeHasKeyed ? "hmac-sha256" : "sha256",
                    InitialPreviousEntryHash = firstSeg.InitialPreviousEntryHash,
                    InitialMerkleRoot = firstSeg.InitialMerkleRoot,
                    ChainHeadHash = lastSeg.LastEntryHash,
                    MerkleRoot = lastSeg.MerkleRoot,
                    TotalRecordCount = rangeRecords,
                    FirstRecordSeq = rangeRecords > 0 ? range.First(e => e.Meta.RecordCount > 0).Meta.FirstRecordSeq : 0,
                    LastRecordSeq = rangeRecords > 0 ? range.Last(e => e.Meta.RecordCount > 0).Meta.LastRecordSeq : 0,
                    FirstRecordTimestampUtc = range.FirstOrDefault(e => e.Meta.FirstRecordTimestampUtc.HasValue).Meta?.FirstRecordTimestampUtc,
                    LastRecordTimestampUtc = range.LastOrDefault(e => e.Meta.LastRecordTimestampUtc.HasValue).Meta?.LastRecordTimestampUtc,
                    Segments = range.Select(e => e.Meta).ToList(),
                    TailSealed = !range.Any(e => unsealedTailNames.Contains(e.Meta.FileName))
                };

                manifest.ManifestSha256 = manifest.ComputeManifestSha256();
                var copyPlan = range
                    .Select(e => (e.SourcePath, e.Meta.FileName, e.Meta.Sha256))
                    .ToList();

                try
                {
                    // Signing sits inside the partial-result handler: a signer failure after an earlier range was
                    // published must still report that bundle, and the range whose signing failed is never written.
                    if (_signManifest != null)
                    {
                        var sig = _signManifest(Encoding.UTF8.GetBytes(manifest.ComputeCanonicalPayload()));
                        manifest.SignedByKeyId = sig.KeyId;
                        manifest.SignatureAlgorithm = sig.Algorithm;
                        manifest.PublicKeySpkiBase64 = sig.PublicKeySpkiBase64;
                        manifest.ManifestSignatureBase64 = sig.SignatureBase64;
                    }

                    lastManifestPath = await _target.WriteArchiveBundleAsync(archiveId, copyPlan, manifest, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException && publishedIds.Count > 0)
                {
                    return new WormArchiveRunResult
                    {
                        Succeeded = false,
                        ArchiveId = publishedIds[^1],
                        ManifestPath = lastManifestPath,
                        Manifest = lastManifest,
                        PublishedArchiveIds = publishedIds,
                        ArchivedSegmentCount = grandTotalSegments,
                        SkippedAlreadyArchivedCount = skippedAlreadyArchived,
                        SkippedActiveOrNotAgedCount = skippedActiveOrNotAged,
                        TotalRecordCount = grandTotalRecords,
                        TotalBytesCopied = grandTotalBytes,
                        UnsealedEligibleSegments = unsealedEligible,
                        Message = $"Archive run failed after publishing {publishedIds.Count} bundle(s) ({string.Join(", ", publishedIds)}; {grandTotalSegments} segment(s), {grandTotalRecords} record(s), {grandTotalBytes} bytes): {ex.Message}"
                    };
                }

                lastManifest = manifest;
                publishedIds.Add(archiveId);
                grandTotalSegments += range.Count;
                grandTotalRecords += rangeRecords;
                grandTotalBytes += rangeBytes;
            }

            bool allSucceeded = unsealedEligible.Count == 0;
            string bundleSummary = publishedIds.Count == 1
                ? $"'{publishedIds[0]}'"
                : $"{publishedIds.Count} bundles ({string.Join(", ", publishedIds)})";

            string message = allSucceeded
                ? $"Archived {grandTotalSegments} sealed segment(s) ({grandTotalRecords} record(s), {grandTotalBytes} bytes) to {bundleSummary}. Live ledger segments remain untouched."
                : $"Archived {grandTotalSegments} sealed segment(s) to {bundleSummary}, but failed to seal {unsealedEligible.Count} eligible segment(s): {string.Join(", ", unsealedEligible)}.";
            if (unsealedTailNames.Count > 0)
            {
                message += $" Never-sealed tail bundled with TailSealed=false (unverified at its end, not certified, never purge evidence): {string.Join(", ", unsealedTailNames.OrderBy(n => n, LedgerFileOrder.Comparer))}.";
            }

            return new WormArchiveRunResult
            {
                Succeeded = allSucceeded,
                ArchiveId = publishedIds[^1],
                ManifestPath = lastManifestPath,
                ArchivedSegmentCount = grandTotalSegments,
                SkippedAlreadyArchivedCount = skippedAlreadyArchived,
                SkippedActiveOrNotAgedCount = skippedActiveOrNotAged,
                TotalRecordCount = grandTotalRecords,
                TotalBytesCopied = grandTotalBytes,
                Manifest = lastManifest,
                PublishedArchiveIds = publishedIds,
                UnsealedEligibleSegments = unsealedEligible,
                UnsealedTailBundledSegments = unsealedTailNames.OrderBy(n => n, LedgerFileOrder.Comparer).ToList(),
                Message = message
            };
        }

        private static List<List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)>> SplitIntoContiguousRanges(
            List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)> eligible)
        {
            var ranges = new List<List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)>>();
            var current = new List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)> { eligible[0] };

            for (int i = 1; i < eligible.Count; i++)
            {
                var prevSeg = eligible[i - 1].Meta;
                var currSeg = eligible[i].Meta;
                bool contiguous =
                    string.Equals(currSeg.InitialPreviousEntryHash, prevSeg.LastEntryHash, StringComparison.Ordinal) &&
                    (prevSeg.RecordCount == 0 || currSeg.RecordCount == 0 || currSeg.FirstRecordSeq == prevSeg.LastRecordSeq + 1);

                if (!contiguous)
                {
                    ranges.Add(current);
                    current = new List<(string SourcePath, WormArchiveSegmentManifest Meta, bool HasKeyed)>();
                }

                current.Add(eligible[i]);
            }

            ranges.Add(current);
            return ranges;
        }

        private bool ProcessLine(
            byte[] buffer,
            int length,
            long lineStartOffset,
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
            // Strip UTF-8 BOM only at byte offset 0, matching TamperProofLogChain and WormDrDrillRunner.
            if (lineStartOffset == 0 && span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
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
