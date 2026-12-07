// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Storage engine for immutable, tamper-evident log records chained via SHA-256 Merkle proofs,
    /// enforcing 90-day WORM retention under Thai Computer Crime Act B.E. 2560 Section 26.
    /// </summary>
    /// <summary>A chain-integrity verdict together with the newest entries of the state that was verified.</summary>
    /// <param name="ChainIntact">True if the whole chain verified.</param>
    /// <param name="RecentEntries">Newest entries of the verified state, newest first (empty for a genesis ledger).</param>
    /// <param name="TotalEntryCount">Entries in the verified state, when the store knows it (captured with the verdict).</param>
    public sealed record LedgerVerificationSnapshot(bool ChainIntact, IReadOnlyList<TumLogEntry> RecentEntries, long? TotalEntryCount = null);

    public interface ITamperProofLogStorage
    {
        /// <summary>
        /// Atomically appends a log entry to the immutable cryptographic chain and returns a verification receipt.
        /// </summary>
        /// <param name="entry">The sanitized log entry to persist.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>A receipt containing the entry hash, previous hash, and Merkle root.</returns>
        Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default);

        /// <summary>
        /// Starts appending a batch of entries in list order, returning one receipt task per entry.
        /// Group-commit implementations override this to enqueue every entry before initiating a flush so an
        /// uncontended batch seals in a single fsync instead of sealing the first entry alone.
        /// </summary>
        /// <param name="entries">The sanitized log entries to persist in order.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>Receipt tasks matching <paramref name="entries"/> by index.</returns>
        IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entries);

            var tasks = new Task<TamperProofReceipt>[entries.Count];
            for (int i = 0; i < entries.Count; i++)
            {
                tasks[i] = AppendEntryAsync(entries[i], cancellationToken);
            }

            return tasks;
        }

        /// <summary>
        /// Traverses the entire recorded log chain from genesis to head, verifying that no entries
        /// have been altered, removed, or inserted out of order.
        /// </summary>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns><c>true</c> if the entire cryptographic chain is unbroken; otherwise <c>false</c>.</returns>
        Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Retrieves the most recent log entries up to the specified limit, newest first.
        /// Served from a bounded in-memory window (<see cref="TumLogOptions.RecentEntryCacheSize"/>),
        /// so at most that many entries are returned regardless of <paramref name="count"/>.
        /// Full-history access goes through the ledger files (verification, compliance export) or a query store.
        /// </summary>
        /// <param name="count">Maximum entries to fetch.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>List of recent log entries.</returns>
        Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default);

        /// <summary>
        /// Streams the sealed entries oldest first (append order), for start-up replay such as restoring Sigma
        /// correlation windows. Stores that keep full history on disk override this to read it; the default falls
        /// back to the bounded recent window.
        /// </summary>
        IEnumerable<TumLogEntry> ReadSealedEntries()
            => GetRecentEntriesAsync(int.MaxValue).GetAwaiter().GetResult().Reverse();

        /// <summary>
        /// Verifies the chain and returns the newest entries of that same verified state, so a reported head
        /// hash / Merkle root always belongs to the ledger the verdict describes (no append can land between).
        /// The default implementation is two calls and is only as consistent as the storage makes it;
        /// implementations with a write lock should override it to do both under one lock.
        /// </summary>
        /// <param name="recentCount">Maximum recent entries to return, newest first.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        async Task<LedgerVerificationSnapshot> VerifyChainWithRecentEntriesAsync(int recentCount, CancellationToken cancellationToken = default)
            => new(await VerifyChainIntegrityAsync(cancellationToken).ConfigureAwait(false),
                   await GetRecentEntriesAsync(recentCount, cancellationToken).ConfigureAwait(false));

        /// <summary>
        /// Generates a standardized audit report export for regulatory submission to the Thai Ministry of Digital Economy and Society (MDES).
        /// <para>
        /// Contract: the export contains each entry exactly as it was sealed into the ledger at append time.
        /// Delivery status to other sinks (<c>DispatchedSinks</c>, <c>FailedSinks</c>) is set after sealing, is
        /// not part of the entry hash, and is therefore operational telemetry rather than evidence: exported
        /// entries show it in its append-time state. Delivery outcomes belong in operational monitoring.
        /// </para>
        /// </summary>
        /// <param name="fromUtc">Start timestamp in UTC.</param>
        /// <param name="toUtc">End timestamp in UTC.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>Formatted JSON or markdown compliance audit bundle with Merkle root verification.</returns>
        Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default);
    }

    /// <summary>
    /// Optional extension interface allowing storage engines to expose total persisted ledger entry count
    /// without materializing all historical entries in memory.
    /// </summary>
    public interface ILedgerEntryCountProvider
    {
        /// <summary>
        /// Total number of entries currently recorded in the durable ledger chain.
        /// </summary>
        long TotalEntryCount { get; }
    }
}
