// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Storage target abstraction for WORM cold archive bundles (copied sealed ledger segments plus atomic manifest).
    /// </summary>
    public interface IWormArchiveTarget
    {
        /// <summary>Target kind identifier (for example <c>directory</c>).</summary>
        string TargetKind { get; }

        /// <summary>Configured root location of this archive target.</summary>
        string TargetLocation { get; }

        /// <summary>
        /// Copies the specified sealed segments and writes <paramref name="manifest"/> atomically into a new archive
        /// bundle identified by <paramref name="archiveId"/>. Never modifies or deletes source files.
        /// Returns the path or locator of the written manifest.
        /// </summary>
        Task<string> WriteArchiveBundleAsync(
            string archiveId,
            IReadOnlyList<(string SourcePath, string FileName, string ExpectedSha256)> segments,
            WormArchiveManifest manifest,
            CancellationToken cancellationToken = default);

        /// <summary>Lists all valid, parseable manifests stored under this target, newest first.</summary>
        Task<IReadOnlyList<WormArchiveManifest>> ListManifestsAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns true only when a valid, hash-verified manifest in this target records the exact segment
        /// (<paramref name="fileName"/>, <paramref name="sizeBytes"/>, <paramref name="sha256"/>) AND the archived
        /// segment file exists intact in the target.
        /// </summary>
        Task<bool> IsSegmentArchivedAsync(
            string fileName,
            long sizeBytes,
            string sha256,
            CancellationToken cancellationToken = default);

        /// <summary>
        /// Resolves the directory path of an existing archive bundle identified by <paramref name="archiveId"/>,
        /// rejecting invalid or path-traversing identifiers.
        /// </summary>
        Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, CancellationToken cancellationToken = default);
    }
}
