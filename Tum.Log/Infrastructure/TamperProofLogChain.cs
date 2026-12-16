// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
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
    /// Thread-safe storage engine providing immutable SHA-256 Merkle chained persistence,
    /// enforcing 90-day WORM retention under Thai Computer Crime Act B.E. 2560 Section 26.
    /// Fully optimized for .NET 8/10 Native AOT via source-generated JSON serialization.
    /// </summary>
    public class TamperProofLogChain : ITamperProofLogStorage, ILedgerEntryCountProvider
    {
        public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

        /// <summary>
        /// Hash format applied to new entries. Older entries keep verifying under the format recorded in
        /// <see cref="TumLogEntry.HashVersion"/>; see <see cref="ComputeEntryHash"/>.
        /// </summary>
        public const int CurrentHashVersion = 2;

        /// <summary>HMAC-SHA256 over the v2 payload, keyed with <see cref="TumLogOptions.LedgerHmacKey"/>.</summary>
        public const int KeyedHashVersion = 3;

        /// <summary>Minimum HMAC key length (bytes): the SHA-256 block-security level.</summary>
        public const int MinHmacKeyBytes = 32;

        private readonly TumLogOptions _options;
        private readonly byte[]? _hmacKey;

        /// <summary>Hash version stamped on new entries: keyed (v3) when a ledger key is configured, otherwise v2.</summary>
        public int AppendHashVersion => _hmacKey != null ? KeyedHashVersion : CurrentHashVersion;
        private readonly SemaphoreSlim _lock = new(1, 1);

        /// <summary>Appends waiting to be sealed; drained in batches by whichever caller holds <see cref="_lock"/>.</summary>
        private readonly ConcurrentQueue<PendingAppend> _pendingAppends = new();

        /// <summary>0 = idle, 1 = a single leader drain loop is running or waiting on <see cref="_lock"/>.</summary>
        private int _drainActive;

        /// <summary>Upper bound on entries sealed by one fsync (bounds batch memory and worst-case latency).</summary>
        internal const int MaxGroupCommitEntries = 1024;

        private sealed class PendingAppend
        {
            public PendingAppend(TumLogEntry entry) => Entry = entry;

            public TumLogEntry Entry { get; }
            public TaskCompletionSource<TamperProofReceipt> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>0 = queued, 1 = taken into a batch, 2 = cancelled by its caller before being taken.</summary>
            public int State;
        }
        private readonly int _recentCapacity;

        // Bounded window of the newest entries (oldest first). The ledger files hold the full history;
        // this only serves GetRecentEntriesAsync so memory stays flat no matter how long the server runs.
        private readonly List<TumLogEntry> _recentEntries = new();

        // Entries appended to (or loaded from) the ledger files, used to detect missing lines on disk.
        private long _totalEntryCount;
        private string _lastBlockHash = GenesisHash;
        private string _currentMerkleRoot = GenesisHash;
        private bool _startupCorruptionDetected;
        private string? _appendBlockedReason;
        private WormKeyBoundary? _keyBoundary;
        private bool _boundaryCorrupt;
        private bool _anyKeyedEntryLoaded;

        /// <inheritdoc />
        public long TotalEntryCount => Volatile.Read(ref _totalEntryCount);

        private long _sealedBatchCount;

        /// <summary>Diagnostics: fsynced append batches so far (entries / batches = average group-commit size).</summary>
        public long SealedBatchCount => Volatile.Read(ref _sealedBatchCount);

        /// <summary>True when startup recovered chain state from a sealed daily checkpoint instead of scanning from genesis.</summary>
        public bool UsedFastSeekCheckpointOnStartup { get; private set; }

        /// <summary>
        /// Initializes a new instance of the <see cref="TamperProofLogChain"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        public TamperProofLogChain(TumLogOptions? options = null)
        {
            _options = options ?? new TumLogOptions();
            if (_options.RecentEntryCacheSize < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(options), _options.RecentEntryCacheSize,
                    "RecentEntryCacheSize must be at least 1.");
            }

            _recentCapacity = _options.RecentEntryCacheSize;
            if (_options.LedgerHmacKey is { } key)
            {
                if (key.Length < MinHmacKeyBytes)
                {
                    throw new ArgumentException($"LedgerHmacKey must be at least {MinHmacKeyBytes} bytes.", nameof(options));
                }

                _hmacKey = (byte[])key.Clone();
            }

            EnsureStorageDirectoryExists();
            LoadOrValidateKeyBoundaryBeforeLoad();
            LoadPersistedLedgerFromDisk();
            FinalizeKeyBoundaryAfterLoad();
            EnsureKeyMatchesKeyedTail();
        }

        /// <summary>
        /// Fail closed before any append (verification still runs and reports the chain as broken): once the ledger
        /// tail is keyed (v3), appending without the key would stamp an unkeyed v2 entry (a downgrade verification
        /// rejects forever), and a different key would extend a chain whose existing digests it cannot reproduce.
        /// </summary>
        private void EnsureKeyMatchesKeyedTail()
        {
            var tail = _recentEntries.Count > 0 ? _recentEntries[^1] : null;
            if (tail?.HashVersion != KeyedHashVersion)
            {
                return;
            }

            if (_hmacKey == null)
            {
                _appendBlockedReason =
                    "The ledger contains HMAC-keyed (v3) entries but no LedgerHmacKey is configured; refusing to append unkeyed entries.";
            }
            else if (!TryComputeEntryHash(tail, out string tailHash) || !string.Equals(tailHash, tail.TamperProofHash, StringComparison.Ordinal))
            {
                _appendBlockedReason =
                    "The ledger's latest keyed entry does not verify under the configured LedgerHmacKey (wrong key, or the tail was altered); refusing to append.";
            }
        }

        /// <inheritdoc />
        /// <remarks>
        /// Group commit: concurrent appends queue up while one batch is being fsynced, and the next lock holder seals
        /// all of them (in queue order, chained one after another) with a single write and a single
        /// <c>Flush(true)</c>. Every caller's receipt completes only after the fsync that covers its entry, so the
        /// contract is unchanged: a returned receipt means the entry is durable on disk. A caller cancelled before its
        /// entry was taken into a batch is not appended; once taken, the append completes regardless.
        /// </remarks>
        public async Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entry);

            if (_appendBlockedReason != null)
            {
                throw new InvalidOperationException(_appendBlockedReason);
            }

            // A caller that is already cancelled never joins the queue (a batch could otherwise write it anyway).
            cancellationToken.ThrowIfCancellationRequested();
            var pending = new PendingAppend(entry);

            // Cancellation claims the entry with the same 0 -> x transition batch selection uses: whichever wins decides
            // whether it is written (receipt) or not (cancelled), with no window in between.
            using var cancellation = RegisterCancellation(pending, cancellationToken);
            _pendingAppends.Enqueue(pending);
            EnsureDraining();

            return await pending.Completion.Task.ConfigureAwait(false);
        }

        /// <inheritdoc />
        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entries);

            if (entries.Count == 0)
            {
                return Array.Empty<Task<TamperProofReceipt>>();
            }

            var tasks = new Task<TamperProofReceipt>[entries.Count];
            bool anyQueued = false;
            bool canCancel = cancellationToken.CanBeCanceled;

            for (int i = 0; i < entries.Count; i++)
            {
                var entry = entries[i];
                if (entry == null)
                {
                    tasks[i] = Task.FromException<TamperProofReceipt>(new ArgumentNullException(nameof(entries)));
                    continue;
                }

                if (_appendBlockedReason != null)
                {
                    tasks[i] = Task.FromException<TamperProofReceipt>(new InvalidOperationException(_appendBlockedReason));
                    continue;
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    tasks[i] = Task.FromCanceled<TamperProofReceipt>(cancellationToken);
                    continue;
                }

                var pending = new PendingAppend(entry);
                if (canCancel)
                {
                    var registration = RegisterCancellation(pending, cancellationToken);
                    _pendingAppends.Enqueue(pending);
                    tasks[i] = AwaitAndDisposeRegistrationAsync(pending.Completion.Task, registration);
                }
                else
                {
                    _pendingAppends.Enqueue(pending);
                    tasks[i] = pending.Completion.Task;
                }

                anyQueued = true;
            }

            // Kick the single leader drain only after every entry in the batch is enqueued, so an uncontended
            // batch seals together in one fsync instead of flushing entry 0 alone first.
            if (anyQueued)
            {
                EnsureDraining();
            }

            return tasks;
        }

        private static CancellationTokenRegistration RegisterCancellation(PendingAppend pending, CancellationToken cancellationToken)
        {
            if (!cancellationToken.CanBeCanceled)
            {
                return default;
            }

            return cancellationToken.Register(static state =>
            {
                var (p, token) = ((PendingAppend, CancellationToken))state!;
                if (Interlocked.CompareExchange(ref p.State, 2, 0) == 0)
                {
                    p.Completion.TrySetCanceled(token);
                }
            }, (pending, cancellationToken));
        }

        private static async Task<TamperProofReceipt> AwaitAndDisposeRegistrationAsync(
            Task<TamperProofReceipt> completion,
            CancellationTokenRegistration registration)
        {
            await using (registration.ConfigureAwait(false))
            {
                return await completion.ConfigureAwait(false);
            }
        }

        private void EnsureDraining()
        {
            if (Interlocked.CompareExchange(ref _drainActive, 1, 0) == 0)
            {
                _ = DrainLoopAsync();
            }
        }

        private async Task DrainLoopAsync()
        {
            try
            {
                while (true)
                {
                    await _lock.WaitAsync().ConfigureAwait(false);
                    try
                    {
                        while (await SealPendingBatchLockedAsync().ConfigureAwait(false))
                        {
                        }
                    }
                    finally
                    {
                        _lock.Release();
                    }

                    // Release drain ownership with a full barrier, then re-check for items enqueued before the reset.
                    Interlocked.Exchange(ref _drainActive, 0);
                    if (_pendingAppends.IsEmpty || Interlocked.CompareExchange(ref _drainActive, 1, 0) != 0)
                    {
                        return;
                    }
                }
            }
            catch
            {
                Interlocked.Exchange(ref _drainActive, 0);
                throw;
            }
        }

        /// <summary>Seals up to <see cref="MaxGroupCommitEntries"/> queued appends with one write + fsync. Caller holds <see cref="_lock"/>.</summary>
        /// <returns><c>false</c> if nothing was queued.</returns>
        private async Task<bool> SealPendingBatchLockedAsync()
        {
            // A failed rollback blocks appends; requests that queued before it was set must not write either.
            if (_appendBlockedReason != null)
            {
                var blocked = new InvalidOperationException(_appendBlockedReason);
                while (_pendingAppends.TryDequeue(out var queued))
                {
                    if (Interlocked.CompareExchange(ref queued.State, 1, 0) == 0)
                    {
                        queued.Completion.TrySetException(blocked);
                    }
                }

                return false;
            }

            var batch = new List<(PendingAppend Item, DateTimeOffset RetentionExpiresUtc)>();
            while (batch.Count < MaxGroupCommitEntries && _pendingAppends.TryDequeue(out var next))
            {
                if (Interlocked.CompareExchange(ref next.State, 1, 0) == 0)
                {
                    DateTimeOffset retentionExpiresUtc;
                    try
                    {
                        retentionExpiresUtc = next.Entry.TimestampUtc.AddDays(_options.WormRetentionDays);
                    }
                    catch (ArgumentOutOfRangeException ex)
                    {
                        next.Completion.TrySetException(ex);
                        continue;
                    }

                    batch.Add((next, retentionExpiresUtc));
                }
            }

            if (batch.Count == 0)
            {
                return false;
            }

            // Chain the batch in queue order against a provisional head; the real head moves only after the fsync.
            string lastHash = _lastBlockHash;
            string merkleRoot = _currentMerkleRoot;
            var receipts = new List<TamperProofReceipt>(batch.Count);
            try
            {
                var buffer = new MemoryStream(Math.Min(batch.Count * 768, 4 * 1024 * 1024));
                foreach (var (item, retentionExpiresUtc) in batch)
                {
                    var e = item.Entry;
                    e.PreviousEntryHash = lastHash;
                    e.HashVersion = AppendHashVersion;
                    e.TamperProofHash = ComputeEntryHash(e);
                    merkleRoot = ComputeMerkleNode(merkleRoot, e.TamperProofHash);
                    e.MerkleRoot = merkleRoot;
                    lastHash = e.TamperProofHash;

                    await JsonSerializer.SerializeAsync(buffer, e, TumLogJsonSerializerContext.Default.TumLogEntry).ConfigureAwait(false);
                    await buffer.WriteAsync(NewLineBytes).ConfigureAwait(false);

                    // Built before persisting: anything that can throw must fail the whole batch, not strand callers.
                    receipts.Add(new TamperProofReceipt
                    {
                        LogId = e.LogId,
                        EntryHashSha256 = e.TamperProofHash,
                        PreviousEntryHashSha256 = e.PreviousEntryHash,
                        MerkleRootSha256 = e.MerkleRoot,
                        NtpTimestampUtc = e.TimestampUtc,
                        IsChainIntact = true,
                        WormRetentionExpiresUtc = retentionExpiresUtc
                    });
                }

                // Persist durably to WORM disk storage BEFORE mutating in-memory head state (fail closed)
                await PersistBatchToFileAsync(buffer.GetBuffer().AsMemory(0, (int)buffer.Length)).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // Head unchanged: every caller in the batch sees the failure (none is acknowledged).
                foreach (var (item, _) in batch)
                {
                    item.Completion.TrySetException(ex);
                }

                return true;
            }

            _currentMerkleRoot = merkleRoot;
            _lastBlockHash = lastHash;
            Interlocked.Increment(ref _sealedBatchCount);
            for (int i = 0; i < batch.Count; i++)
            {
                _totalEntryCount++;
                AddToRecentWindow(batch[i].Item.Entry);
                batch[i].Item.Completion.TrySetResult(receipts[i]);
            }

            return true;
        }

        /// <inheritdoc />
        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => (await VerifyLedgerAsync(onEntry: null, stopOnFirstBreak: true, cancellationToken).ConfigureAwait(false)).Intact;

        /// <inheritdoc />
        public async Task<LedgerVerificationSnapshot> VerifyChainWithRecentEntriesAsync(int recentCount, CancellationToken cancellationToken = default)
        {
            TumLogEntry[] recent = Array.Empty<TumLogEntry>();
            var result = await VerifyLedgerAsync(onEntry: null, stopOnFirstBreak: true, cancellationToken, underLock: () =>
            {
                // Taken with the final check, so they describe the verified state. Detached copies: the snapshot must keep
                // describing it even if a caller re-appends one of these entry objects later (append mutates hash fields).
                recent = RecentEntriesLocked(recentCount)
                    .Select(e => JsonSerializer.Deserialize(
                        JsonSerializer.Serialize(e, TumLogJsonSerializerContext.Default.TumLogEntry),
                        TumLogJsonSerializerContext.Default.TumLogEntry)!)
                    .ToArray();
            }).ConfigureAwait(false);
            return new LedgerVerificationSnapshot(result.Intact, recent, result.EntryCount);
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return RecentEntriesLocked(count);
            }
            finally
            {
                _lock.Release();
            }
        }

        private IReadOnlyList<TumLogEntry> RecentEntriesLocked(int count)
        {
            int available = Math.Min(_recentEntries.Count, _recentCapacity);
            int take = Math.Min(Math.Max(count, 0), available);
            if (take == 0)
            {
                return Array.Empty<TumLogEntry>();
            }

            var slice = _recentEntries.GetRange(_recentEntries.Count - take, take);
            slice.Reverse();
            return slice.AsReadOnly();
        }

        /// <inheritdoc />
        public async Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
        {
            // One pass over the ledger files: verifies the whole chain and collects the requested range.
            // Reading from disk (not the recent window) keeps the export complete for any period.
            var filtered = new List<TumLogEntry>();
            var entryHashes = new List<string>();
            var result = await VerifyLedgerAsync(
                e =>
                {
                    if (e.TimestampUtc >= fromUtc && e.TimestampUtc <= toUtc)
                    {
                        filtered.Add(e);
                        entryHashes.Add(e.TamperProofHash);
                    }
                },
                stopOnFirstBreak: false,
                cancellationToken).ConfigureAwait(false);

            string globalMerkleRoot = ComputeBinaryMerkleRoot(entryHashes);

            var bundle = new TumAuditExportBundle
            {
                AuditCertification = "TUM-TRUST-SECURITY-COMPLIANCE-CCA2560-SEC26",
                ComplianceStandard = "Thai Computer Crime Act B.E. 2560 Section 26 & PDPA B.E. 2562",
                GeneratedUtc = DateTimeOffset.UtcNow,
                NtpSynchronizedWith = "UNSYNCHRONIZED (Local UTC)",
                TotalEntriesAudited = filtered.Count,
                ChainHeadHash = result.Head,
                GlobalMerkleRoot = globalMerkleRoot,
                ChainIntegrityVerified = result.Intact,
                Entries = filtered
            };

            return JsonSerializer.Serialize(bundle, TumLogIndentedJsonSerializerContext.Default.TumAuditExportBundle);
        }

        private readonly record struct LedgerVerification(bool Intact, string Head, long EntryCount);

        /// <summary>Bytes left for the final pass, which runs under the append lock (~4 MiB is ~5k entries, milliseconds).</summary>
        internal const long FinalVerifyPassBytes = 4L * 1024 * 1024;

        /// <summary>Unlocked passes before the final one runs under the lock anyway (bounds a verify under heavy ingest).</summary>
        private const int MaxUnlockedVerifyPasses = 8;

        /// <summary>
        /// Verifies the whole chain on disk without holding the append lock for the bulk of the scan (TS-141: a locked
        /// scan of a few million entries stopped every append for minutes). Ledger files are append-only, and a batch's
        /// bytes exist only once its fsync has returned under the lock, so the file lengths seen under the lock are a
        /// durable frontier: each unlocked pass reads up to one, and the next resumes where it stopped. Once the tail
        /// left is small, a final pass reads it under the lock and checks the entry count and head against the live
        /// chain, as a fully locked scan would. Anything written past the head (appended junk, a rollback that failed)
        /// is inside that final frontier, so it is still caught.
        /// </summary>
        /// <param name="onEntry">Called for every entry that parses, whether or not the chain is intact at that point.</param>
        /// <param name="stopOnFirstBreak">Stop scanning as soon as the chain is known to be broken (pure verification).</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <param name="underLock">Runs with the final check, under the lock, so it sees exactly the verified state.</param>
        private async Task<LedgerVerification> VerifyLedgerAsync(
            Action<TumLogEntry>? onEntry,
            bool stopOnFirstBreak,
            CancellationToken cancellationToken,
            Action? underLock = null)
        {
            // A retention purge must not remove files under the scan cursor and look like tampering.
            using var shared = await LedgerPurgeGate.For(_options.StorageDirectory).EnterVerifyAsync(cancellationToken).ConfigureAwait(false);
            var cursor = new LedgerScanCursor(!_startupCorruptionDetected && !_boundaryCorrupt)
            {
                MinimumHashVersion = _options.MinimumHashVersion,
                KeyBoundary = _keyBoundary
            };
            long lastPassBytes = long.MaxValue;
            for (int pass = 0;
                 pass < MaxUnlockedVerifyPasses && lastPassBytes > FinalVerifyPassBytes && (cursor.Intact || !stopOnFirstBreak);
                 pass++)
            {
                List<(string Path, long Length)> frontier;
                await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    frontier = DurableFrontierLocked();
                    InitializeCursorAnchorLocked(cursor, frontier);
                }
                finally
                {
                    _lock.Release();
                }

                if (!cursor.Intact && stopOnFirstBreak)
                {
                    break;
                }

                lastPassBytes = await ScanLedgerAsync(cursor, frontier, final: false, onEntry, stopOnFirstBreak, cancellationToken).ConfigureAwait(false);
            }

            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var finalFrontier = DurableFrontierLocked();
                InitializeCursorAnchorLocked(cursor, finalFrontier);

                if (cursor.Intact || !stopOnFirstBreak)
                {
                    await ScanLedgerAsync(cursor, finalFrontier, final: true, onEntry, stopOnFirstBreak, cancellationToken).ConfigureAwait(false);
                }

                underLock?.Invoke();

                // Lines missing from disk (truncation or deleted files) show up as a count or head mismatch.
                bool intact = cursor.Intact
                    && cursor.EntryCount == _totalEntryCount
                    && (cursor.EntryCount == 0 || string.Equals(cursor.ExpectedPrev, _lastBlockHash, StringComparison.Ordinal));
                return new LedgerVerification(intact, _lastBlockHash, _totalEntryCount);
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <summary>Ledger files in chain order with their lengths. Caller holds <see cref="_lock"/>, so no batch is mid-write.</summary>
        private List<(string Path, long Length)> DurableFrontierLocked()
            => GetLedgerFilesInOrder().Select(f => (f, new FileInfo(f).Length)).ToList();

        /// <summary>Where a verification has got to, carried from one pass to the next.</summary>
        private sealed class LedgerScanCursor(bool intact)
        {
            public bool Intact = intact;
            public bool AnchorInitialized;
            public readonly List<string> Files = new();   // files reached so far, in chain order
            public readonly List<long> Consumed = new();   // bytes already read from each of Files
            public string ExpectedPrev = GenesisHash;
            public string RollingMerkle = GenesisHash;
            public long EntryCount;
            public long VerifiedCount;   // records that passed every check; EntryCount also counts the one that broke
            public bool KeyedSeen;
            public int? MinimumHashVersion;
            public WormKeyBoundary? KeyBoundary;

            /// <summary>
            /// Set when the first file is the one a committed retention anchor names but whose unlink never completed: the
            /// scan replays it from the prior boundary and it must end exactly where the anchor committed.
            /// </summary>
            public WormRetentionAnchor? PendingUnlinkAnchor;

            /// <summary>A copy of the chain state (not the file progress), so a file can be re-scanned from the same point.</summary>
            public LedgerScanCursor ChainStateCopy() => new(Intact)
            {
                ExpectedPrev = ExpectedPrev,
                RollingMerkle = RollingMerkle,
                EntryCount = EntryCount,
                VerifiedCount = VerifiedCount,
                KeyedSeen = KeyedSeen,
                MinimumHashVersion = MinimumHashVersion,
                KeyBoundary = KeyBoundary
            };
        }

        private void InitializeCursorAnchorLocked(LedgerScanCursor cursor, IReadOnlyList<(string Path, long Length)> frontier)
        {
            if (cursor.AnchorInitialized)
            {
                return;
            }

            cursor.AnchorInitialized = true;
            if (!WormRetentionAnchorStore.TryLoadAnchor(_options.StorageDirectory, _hmacKey, out var anchor, out bool anchorCorrupt) || anchorCorrupt)
            {
                cursor.Intact = false;
                return;
            }

            if (anchor == null)
            {
                return;
            }

            var filePaths = frontier.Select(static f => f.Path).ToList();
            if (!WormRetentionAnchorStore.ResolveStartBoundary(
                    anchor,
                    filePaths,
                    out string startPrev,
                    out string startMerkle,
                    out long startCount,
                    out bool startKeyed))
            {
                cursor.Intact = false;
                return;
            }

            cursor.ExpectedPrev = startPrev;
            cursor.RollingMerkle = startMerkle;
            cursor.EntryCount = startCount;
            cursor.KeyedSeen = startKeyed;
            if (filePaths.Count > 0 && WormRetentionAnchorStore.IsPendingUnlinkFile(anchor, filePaths[0]))
            {
                cursor.PendingUnlinkAnchor = anchor;
            }
        }

        /// <summary>
        /// Streams the ledger from the cursor up to <paramref name="frontier"/>, re-deriving each entry hash, the
        /// previous-hash link and the rolling Merkle root. Memory use is one line at a time regardless of ledger size.
        /// </summary>
        /// <param name="cursor">The scan cursor tracking file progress and rolling hash state.</param>
        /// <param name="frontier">The snapshot of ledger file paths and lengths to scan up to.</param>
        /// <param name="final">The pass under the lock: reads to the end of every file, an unterminated last record included.</param>
        /// <param name="onEntry">Optional callback invoked for each verified entry.</param>
        /// <param name="stopOnFirstBreak">True to stop scanning immediately when a chain break is detected.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>Bytes read in this pass.</returns>
        private async Task<long> ScanLedgerAsync(
            LedgerScanCursor cursor,
            IReadOnlyList<(string Path, long Length)> frontier,
            bool final,
            Action<TumLogEntry>? onEntry,
            bool stopOnFirstBreak,
            CancellationToken cancellationToken)
        {
            // Files are only ever appended to or added: one that vanished, was renamed or got shorter than what an earlier
            // pass already read was tampered with. Checked for every file on every pass, the final one included.
            // ponytail: bytes rewritten in place behind the cursor, at the same length, are not seen by this verify (nor were
            // they by the old single locked scan once it had read past them); the next verify reads them again and catches it.
            for (int i = 0; i < cursor.Files.Count; i++)
            {
                if (i >= frontier.Count
                    || !string.Equals(frontier[i].Path, cursor.Files[i], StringComparison.Ordinal)
                    || frontier[i].Length < cursor.Consumed[i])
                {
                    cursor.Intact = false;
                    return 0;
                }
            }

            long read = 0;
            for (int i = 0; i < frontier.Count; i++)
            {
                if (i == cursor.Files.Count)
                {
                    cursor.Files.Add(frontier[i].Path);
                    cursor.Consumed.Add(0);
                }

                long from = cursor.Consumed[i];
                long fileEnd = frontier[i].Length;

                // An unlocked pass reads whole lines only. A record without its newline (a torn write left by a crash) must
                // not be taken as complete: a later append would make it "record1record2\n", one malformed line, and a
                // pass split at the frontier would otherwise accept both halves. Leave it for the next pass and stop here,
                // since reading later files first would put their entries ahead of it in the chain.
                long to = final ? fileEnd : LastLineEnd(frontier[i].Path, from, fileEnd);
                if (to > from)
                {
                    // A BOM is only a BOM at the start of a file. Resuming mid-file, a reader that skips one would silently drop
                    // "EF BB BF" written after the head, so those bytes must reach the parser and fail it.
                    var stream = new LengthLimitedStream(OpenLedgerForRead(frontier[i].Path, from), to - from);
                    using (var reader = from == 0
                        ? new StreamReader(stream, Encoding.UTF8)
                        : new StreamReader(stream, ResumedUtf8, detectEncodingFromByteOrderMarks: false))
                    {
                        string? line;
                        while ((line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false)) != null)
                        {
                            if (string.IsNullOrWhiteSpace(line))
                            {
                                continue;
                            }

                            CheckLine(cursor, line, onEntry);
                            if (!cursor.Intact && stopOnFirstBreak)
                            {
                                return read;
                            }
                        }
                    }
                    read += to - from;
                    cursor.Consumed[i] = to;
                }

                // A purge commits its anchor before unlinking: a segment left behind by a failed unlink is replayed from
                // the prior boundary, so a file that has since lost whole trailing records would otherwise be accepted.
                if (i == 0 && cursor.PendingUnlinkAnchor is { } pending && cursor.Consumed[0] == fileEnd)
                {
                    cursor.PendingUnlinkAnchor = null;
                    if (cursor.Intact &&
                        !WormRetentionAnchorStore.EndsAtCommittedAnchor(pending, cursor.EntryCount, cursor.ExpectedPrev, cursor.RollingMerkle))
                    {
                        cursor.Intact = false;
                    }
                }

                if (to < fileEnd)
                {
                    break;
                }
            }

            return read;
        }

        /// <summary>The offset just past the last newline in [<paramref name="from"/>, <paramref name="to"/>), or <paramref name="from"/> if there is none.</summary>
        private static long LastLineEnd(string path, long from, long to)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.RandomAccess);
            var buffer = new byte[64 * 1024];
            for (long end = to; end > from;)
            {
                int n = (int)Math.Min(buffer.Length, end - from);
                fs.Seek(end - n, SeekOrigin.Begin);
                fs.ReadExactly(buffer, 0, n);
                int at = Array.LastIndexOf(buffer, (byte)'\n', n - 1, n);
                if (at >= 0)
                {
                    return end - n + at + 1;
                }

                end -= n;
            }

            return from;
        }

        /// <summary>Outcome of a read-only, non-initializing offline ledger snapshot verification.</summary>
        public enum OfflineLedgerSnapshotStatus
        {
            VerifiedIntact = 0,
            VerifiedSnapshotWithLiveWriter = 1,
            TamperDetected = 2,
            DirectoryMissing = 3,
            /// <summary>The newest file shrank mid-scan (a failed write being rolled back, or truncation): no verdict.</summary>
            SnapshotUnstable = 4
        }

        /// <summary>Result returned by <c>VerifyDirectorySnapshotAsync</c>.</summary>
        public readonly record struct OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus Status, long EntriesVerified);

        /// <summary>
        /// Verifies ledger files in <paramref name="storageDirectory"/> against a consistent point-in-time
        /// byte-length snapshot without creating directories, writing checkpoints, or comparing against a
        /// separate startup head/count. Safe to invoke from offline CLI diagnostics even if a live server
        /// appends concurrently.
        /// </summary>
        public static Task<OfflineLedgerSnapshotResult> VerifyDirectorySnapshotAsync(
            string storageDirectory,
            byte[]? hmacKey = null,
            CancellationToken cancellationToken = default)
            => VerifyDirectorySnapshotAsync(storageDirectory, hmacKey, afterFrontier: null, cancellationToken);

        public static Task<OfflineLedgerSnapshotResult> VerifyDirectorySnapshotAsync(
            string storageDirectory,
            byte[]? hmacKey,
            int? minimumHashVersion,
            CancellationToken cancellationToken = default)
            => VerifyDirectorySnapshotAsync(storageDirectory, hmacKey, afterFrontier: null, cancellationToken, minimumHashVersion: minimumHashVersion);

        // afterFrontier runs once the file lengths are captured, beforeTailRead just before the newest file's tail is
        // read, afterTailCheck once an unterminated tail has been found not to grow yet, and afterPendingTailCheck once that
        // tail has been judged, afterTailScan once a stable tail has been read, and afterRollbackObserved once a cut-back
        // has been seen and before its verdict is settled, so tests can change the files mid-scan.
        internal static async Task<OfflineLedgerSnapshotResult> VerifyDirectorySnapshotAsync(
            string storageDirectory,
            byte[]? hmacKey,
            Action? afterFrontier,
            CancellationToken cancellationToken,
            Action? beforeTailRead = null,
            Action? afterTailCheck = null,
            Action? afterPendingTailCheck = null,
            Action? afterTailScan = null,
            Action? afterRollbackObserved = null,
            int? minimumHashVersion = null)
        {
            if (hmacKey != null && hmacKey.Length < MinHmacKeyBytes)
            {
                throw new ArgumentException($"LedgerHmacKey must be at least {MinHmacKeyBytes} bytes.", nameof(hmacKey));
            }

            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(storageDirectory) || !Directory.Exists(storageDirectory))
            {
                return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.DirectoryMissing, 0);
            }

            var files = LedgerFileOrder.Sort(Directory.GetFiles(storageDirectory, "tumlog_*.jsonl"));
            var frontier = new List<(string Path, long Length)>(files.Count);
            foreach (string file in files)
            {
                frontier.Add((file, new FileInfo(file).Length));
            }

            if (!TryLoadKeyBoundary(storageDirectory, hmacKey, out var keyBoundary, out bool boundaryCorrupt) || boundaryCorrupt)
            {
                return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, 0);
            }

            if (minimumHashVersion >= KeyedHashVersion && hmacKey == null)
            {
                return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, 0);
            }

            afterFrontier?.Invoke();

            var cursor = new LedgerScanCursor(intact: true)
            {
                MinimumHashVersion = minimumHashVersion,
                KeyBoundary = keyBoundary
            };
            bool liveWriterObserved = false;

            // An unterminated record at the newest file's captured end that had not grown when checked: possibly an append
            // still being written. It is judged only after the complete lines, once it is known whether the file grew.
            (string Path, long Start, long End)? pendingTail = null;

            // The chain state before the newest file, so a rollback seen only at the pending-tail check is judged like one
            // seen during the scan.
            LedgerScanCursor? newestBefore = null;

            // The verified unterminated tail record, held back until the final length check: an append that starts after
            // the tail was read can join it to the next record on disk, so it is counted only if the file still ends where
            // it was captured.
            LedgerScanCursor? verifiedTail = null;

            // Only the newest file can lose bytes legitimately: the writer cuts back a batch whose fsync failed, and the
            // captured length may have included it.
            bool NewestFileShrank()
            {
                if (frontier.Count == 0)
                {
                    return false;
                }

                var newest = new FileInfo(frontier[^1].Path);
                return newest.Exists && newest.Length < frontier[^1].Length;
            }

            async Task<bool> ScanFileAsync(LedgerScanCursor scan, string path, long scanEnd, long scanStart = 0)
            {
                var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                fs.Seek(scanStart, SeekOrigin.Begin);
                var limited = new LengthLimitedStream(fs, scanEnd - scanStart);
                // As in the live verifier: only a file's first bytes can be a BOM. Resumed mid-file, "EF BB BF" must reach
                // the parser and fail it instead of being skipped as a preamble.
                using var reader = scanStart == 0
                    ? new StreamReader(limited, Encoding.UTF8)
                    : new StreamReader(limited, ResumedUtf8, detectEncodingFromByteOrderMarks: false);
                string? line;
                while ((line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false)) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    CheckLine(scan, hmacKey, line, onEntry: null);
                    if (!scan.Intact)
                    {
                        return false;
                    }
                }

                return true;
            }

            // The newest file was cut back mid-scan. The cut can explain a failure only in the bytes it removed: re-scan the
            // complete lines that are still there, which the writer never rewrites. A break among them is tampering.
            async Task<OfflineLedgerSnapshotResult> RolledBackVerdictAsync(LedgerScanCursor before, string path, long capturedLength)
            {
                afterRollbackObserved?.Invoke();
                long retainedEnd;
                try
                {
                    retainedEnd = LastLineEnd(path, 0, Math.Min(capturedLength, new FileInfo(path).Length));
                }
                catch (Exception ex) when (ex is EndOfStreamException or FileNotFoundException)
                {
                    return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.SnapshotUnstable, before.VerifiedCount);
                }

                return retainedEnd > 0 && !await ScanFileAsync(before, path, retainedEnd).ConfigureAwait(false)
                    ? new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, before.VerifiedCount)
                    : new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.SnapshotUnstable, before.VerifiedCount);
            }

            for (int i = 0; i < frontier.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                (string path, long length) = frontier[i];
                if (length == 0)
                {
                    continue;
                }

                bool newest = i == frontier.Count - 1;
                long scanEnd = length;
                if (newest)
                {
                    if (NewestFileShrank())
                    {
                        return await RolledBackVerdictAsync(cursor, path, length).ConfigureAwait(false);
                    }

                    beforeTailRead?.Invoke();
                    long lastNewline;
                    try
                    {
                        lastNewline = LastLineEnd(path, 0, length);
                    }
                    catch (EndOfStreamException) when (NewestFileShrank())
                    {
                        // Cut back between the length check and the tail read: the same rollback, caught one step later.
                        return await RolledBackVerdictAsync(cursor, path, length).ConfigureAwait(false);
                    }

                    if (lastNewline < length)
                    {
                        if (!File.Exists(path))
                        {
                            return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount);
                        }

                        long currentLen = new FileInfo(path).Length;
                        if (currentLen > length)
                        {
                            // A live writer was mid-append at the snapshot boundary; verify up to the last complete line.
                            liveWriterObserved = true;
                        }
                        else
                        {
                            // Not grown yet is not proof the record is finished: the writer may still complete it.
                            pendingTail = (path, lastNewline, length);
                        }

                        scanEnd = lastNewline;
                        afterTailCheck?.Invoke();
                    }
                }

                var before = newest ? cursor.ChainStateCopy() : null;
                newestBefore = before ?? newestBefore;
                if (scanEnd <= 0)
                {
                    continue;
                }

                if (await ScanFileAsync(cursor, path, scanEnd).ConfigureAwait(false))
                {
                    continue;
                }

                return before == null || !NewestFileShrank()
                    ? new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount)
                    : await RolledBackVerdictAsync(before, path, scanEnd).ConfigureAwait(false);
            }

            if (pendingTail is { } tail && File.Exists(tail.Path))
            {
                long tailLength = new FileInfo(tail.Path).Length;
                if (tailLength < tail.End)
                {
                    // Cut back: the verdict is decided now, before a later append could grow the file past the old end and
                    // read as a live writer.
                    return await RolledBackVerdictAsync(newestBefore!, tail.Path, tail.End).ConfigureAwait(false);
                }

                if (tailLength > tail.End)
                {
                    // The writer finished (or extended) the record: only the complete prefix was verified.
                    liveWriterObserved = true;
                }
                else if (tailLength == tail.End)
                {
                    // A stable tail is the file's real end and must verify like any record. It is read with a separate
                    // cursor and counted only if the file is still at the captured end afterwards: an append that started
                    // meanwhile may have joined this record to the next one on disk.
                    var tailCursor = cursor.ChainStateCopy();
                    bool tailVerified = await ScanFileAsync(tailCursor, tail.Path, tail.End, tail.Start).ConfigureAwait(false);
                    afterTailScan?.Invoke();
                    long afterLength = new FileInfo(tail.Path).Length;
                    if (afterLength < tail.End)
                    {
                        return await RolledBackVerdictAsync(newestBefore!, tail.Path, tail.End).ConfigureAwait(false);
                    }

                    if (afterLength == tail.End)
                    {
                        if (!tailVerified)
                        {
                            return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount);
                        }

                        verifiedTail = tailCursor;
                    }
                    else
                    {
                        // Grew while it was being read: report only the complete prefix.
                        liveWriterObserved = true;
                    }
                }

                afterPendingTailCheck?.Invoke();
            }

            // Re-check the directory after scanning to catch deletions/truncations (tamper) or live appends.
            if (!Directory.Exists(storageDirectory))
            {
                return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount);
            }

            var postFiles = LedgerFileOrder.Sort(Directory.GetFiles(storageDirectory, "tumlog_*.jsonl"));
            if (postFiles.Count < frontier.Count)
            {
                return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount);
            }

            for (int i = 0; i < frontier.Count; i++)
            {
                if (!string.Equals(postFiles[i], frontier[i].Path, StringComparison.Ordinal))
                {
                    return new OfflineLedgerSnapshotResult(OfflineLedgerSnapshotStatus.TamperDetected, cursor.VerifiedCount);
                }

                long postLength = new FileInfo(postFiles[i]).Length;
                if (postLength < frontier[i].Length)
                {
                    return new OfflineLedgerSnapshotResult(
                        i == frontier.Count - 1
                            ? OfflineLedgerSnapshotStatus.SnapshotUnstable
                            : OfflineLedgerSnapshotStatus.TamperDetected,
                        cursor.VerifiedCount);
                }

                if (postLength > frontier[i].Length)
                {
                    liveWriterObserved = true;
                    if (i == frontier.Count - 1)
                    {
                        // Appended to after the tail was read: it may have joined that record, so report the complete prefix.
                        verifiedTail = null;
                    }
                }
            }

            if (postFiles.Count > frontier.Count)
            {
                liveWriterObserved = true;
            }

            // A directory with no ledger files never reaches the checks inside the scan loop. A cancelled run must not
            // be reported as verified.
            cancellationToken.ThrowIfCancellationRequested();

            if (verifiedTail != null)
            {
                cursor.ExpectedPrev = verifiedTail.ExpectedPrev;
                cursor.RollingMerkle = verifiedTail.RollingMerkle;
                cursor.EntryCount = verifiedTail.EntryCount;
                cursor.VerifiedCount = verifiedTail.VerifiedCount;
                cursor.KeyedSeen = verifiedTail.KeyedSeen;
            }

            return new OfflineLedgerSnapshotResult(
                liveWriterObserved
                    ? OfflineLedgerSnapshotStatus.VerifiedSnapshotWithLiveWriter
                    : OfflineLedgerSnapshotStatus.VerifiedIntact,
                cursor.VerifiedCount);
        }

        private void CheckLine(LedgerScanCursor cursor, string line, Action<TumLogEntry>? onEntry)
            => CheckLine(cursor, _hmacKey, line, onEntry);

        private static void CheckLine(LedgerScanCursor cursor, byte[]? hmacKey, string line, Action<TumLogEntry>? onEntry)
        {
            var entry = TryParse(line);
            if (entry == null)
            {
                cursor.Intact = false;
                return;
            }

            onEntry?.Invoke(entry);
            long entryIndex = cursor.EntryCount;
            cursor.EntryCount++;

            cursor.RollingMerkle = ComputeMerkleNode(cursor.RollingMerkle, entry.TamperProofHash);
            if (!IsLinkedEntry(entry, hmacKey, cursor.ExpectedPrev, cursor.RollingMerkle) ||
                !MeetsHashVersionPolicy(entry.HashVersion, entryIndex, cursor.MinimumHashVersion, cursor.KeyBoundary))
            {
                cursor.Intact = false;
            }

            // No downgrade after keyed hashing started: otherwise an attacker without the key could rewrite
            // the tail as unkeyed v2 entries and recompute a "valid" plain-SHA-256 chain.
            if (entry.HashVersion == KeyedHashVersion)
            {
                cursor.KeyedSeen = true;
            }
            else if (cursor.KeyedSeen)
            {
                cursor.Intact = false;
            }

            cursor.ExpectedPrev = entry.TamperProofHash;
            if (cursor.Intact)
            {
                cursor.VerifiedCount++;
            }
        }

        /// <summary>Opens a ledger file for reading, positioned at <paramref name="offset"/>. Overridable so tests can pause a verify mid-scan.</summary>
        protected virtual Stream OpenLedgerForRead(string path, long offset)
        {
            var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
            fs.Seek(offset, SeekOrigin.Begin);
            return fs;
        }

        /// <summary>Reads at most <paramref name="length"/> bytes of <paramref name="inner"/>: a verify pass stops at its frontier.</summary>
        private sealed class LengthLimitedStream(Stream inner, long length) : Stream
        {
            private long _remaining = length;

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override int Read(byte[] buffer, int offset, int count) => Took(inner.Read(buffer, offset, Clamp(count)));

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
                => Took(await inner.ReadAsync(buffer[..Clamp(buffer.Length)], cancellationToken).ConfigureAwait(false));

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
                => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    inner.Dispose();
                }

                base.Dispose(disposing);
            }

            private int Clamp(int count) => (int)Math.Min(count, _remaining);

            private int Took(int read)
            {
                _remaining -= read;
                return read;
            }
        }

        /// <summary>
        /// Restores the chain head and the recent window from disk. Uses sealed daily checkpoints
        /// (<c>.checkpoint.json</c>) to fast-seek past completed historical ledger files in O(1),
        /// falling back to streaming from genesis when no valid checkpoint exists. Does not verify;
        /// corruption stays detectable through <see cref="VerifyChainIntegrityAsync"/>.
        /// </summary>
        private void LoadPersistedLedgerFromDisk()
        {
            var files = GetLedgerFilesInOrder().ToList();
            bool anchorKeyedSeen = false;
            WormRetentionAnchor? pendingUnlink = null;
            if (!WormRetentionAnchorStore.TryLoadAnchor(_options.StorageDirectory, _hmacKey, out var anchor, out bool anchorCorrupt) || anchorCorrupt)
            {
                _startupCorruptionDetected = true;
            }
            else if (anchor != null)
            {
                if (WormRetentionAnchorStore.ResolveStartBoundary(
                        anchor,
                        files,
                        out string startPrev,
                        out string startMerkle,
                        out long startCount,
                        out anchorKeyedSeen))
                {
                    _lastBlockHash = startPrev;
                    _currentMerkleRoot = startMerkle;
                    _totalEntryCount = startCount;
                    if (files.Count > 0 && WormRetentionAnchorStore.IsPendingUnlinkFile(anchor, files[0]))
                    {
                        pendingUnlink = anchor;
                    }
                }
                else
                {
                    _startupCorruptionDetected = true;
                }
            }

            if (_startupCorruptionDetected)
            {
                // The head would otherwise stay at genesis (or a guess): a new entry could not link to the purged history.
                _appendBlockedReason =
                    "The retention purge anchor cannot be verified or does not match the surviving ledger segments (wrong or missing LedgerHmacKey, or tampering); refusing to append.";
            }

            if (files.Count == 0)
            {
                return;
            }

            // Invariant: the pending-unlink segment (the committed anchor's file) is trusted only through its bytes. It is
            // replayed record by record from the prior boundary, every hash re-derived, and must end where the anchor
            // says; a checkpoint (its own or a successor's) vouches for stored values only, so it never stands in for
            // that replay. A failed replay blocks appends; an intact one leaves them available.
            bool pendingReplayIntact = true;
            if (pendingUnlink != null && !PendingUnlinkReplaysIntact(files[0], pendingUnlink, CancellationToken.None, out bool pendingUnreadable))
            {
                pendingReplayIntact = false;
                BlockAppendsForDamagedPendingSegment();
                if (pendingUnreadable)
                {
                    // Fail closed without throwing: the fallback scan below would reopen the same unreadable file and
                    // abort startup. Appends stay blocked and the head is not guessed; verification stays available.
                    return;
                }
            }

            // Sticky: once one entry fails to re-derive, nothing from there on is sealed.
            bool sealable = !_startupCorruptionDetected;
            bool sealKeyedSeen = anchorKeyedSeen;
            string boundaryHash = _lastBlockHash;
            int startIndex = 0;
            bool fastSeekPastPending = pendingReplayIntact;
            for (int i = files.Count - 1; i >= 0; i--)
            {
                if (i > 0 && !fastSeekPastPending)
                {
                    continue;
                }

                if (TryLoadValidCheckpoint(files[i], out var checkpoint))
                {
                    bool prefixKeyed = CheckpointedPrefixIsKeyed(files, i, checkpoint, boundaryHash);
                    if ((_options.MinimumHashVersion >= KeyedHashVersion && !prefixKeyed) ||
                        (_keyBoundary != null && checkpoint.TotalEntryCount > _keyBoundary.LegacyEntryCount && !prefixKeyed))
                    {
                        continue;
                    }

                    _lastBlockHash = checkpoint.LastBlockHash;
                    _currentMerkleRoot = checkpoint.CurrentMerkleRoot;
                    _totalEntryCount = checkpoint.TotalEntryCount;
                    sealKeyedSeen |= prefixKeyed;
                    _anyKeyedEntryLoaded |= prefixKeyed;
                    UsedFastSeekCheckpointOnStartup = true;
                    startIndex = i + 1;
                    if (i == 0 && pendingUnlink != null)
                    {
                        // The failed-unlink file is sealed: its checkpoint must record the boundary the anchor committed.
                        BlockAppendsUnlessEndsAtAnchor(pendingUnlink);
                        pendingUnlink = null;
                    }

                    // Warm recent entries backwards from the checkpointed file and earlier files if needed.
                    if (startIndex >= files.Count - 1)
                    {
                        WarmRecentWindowFromHistory(files, i, _recentCapacity);
                    }
                    break;
                }
            }

            for (int i = startIndex; i < files.Count; i++)
            {
                string file = files[i];
                bool fileCorrupted = false;
                long fileLength;

                using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan))
                using (var reader = new StreamReader(fs, Encoding.UTF8))
                {
                    fileLength = fs.Length;
                    string? line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if (string.IsNullOrWhiteSpace(line))
                        {
                            continue;
                        }

                        var entry = TryParse(line);
                        if (entry != null)
                        {
                            if (entry.HashVersion == KeyedHashVersion)
                            {
                                _anyKeyedEntryLoaded = true;
                            }

                            if (!MeetsHashVersionPolicy(entry.HashVersion, _totalEntryCount, _options.MinimumHashVersion, _keyBoundary))
                            {
                                _startupCorruptionDetected = true;
                                sealable = false;
                            }

                            sealable = sealable && ContinuesSealableChain(entry, _lastBlockHash, _currentMerkleRoot, _totalEntryCount, ref sealKeyedSeen);
                            _lastBlockHash = entry.TamperProofHash;
                            _currentMerkleRoot = entry.MerkleRoot;
                            _totalEntryCount++;
                            AddToRecentWindow(entry);
                        }
                        else
                        {
                            fileCorrupted = true;
                            _startupCorruptionDetected = true;
                        }
                    }
                }

                if (i == 0 && pendingUnlink != null)
                {
                    // Replayed from the prior boundary, this file must end where the committed anchor says; one that lost
                    // its last whole records would otherwise become the head a later append links to.
                    if (!BlockAppendsUnlessEndsAtAnchor(pendingUnlink))
                    {
                        sealable = false;
                    }

                    pendingUnlink = null;
                }

                // Seal completed prior-day files so future restarts fast-seek past them in O(1).
                sealable &= !fileCorrupted;
                if (sealable && i < files.Count - 1)
                {
                    TryWriteCheckpoint(file, fileLength, _lastBlockHash, _currentMerkleRoot, _totalEntryCount);
                }
            }
        }

        /// <summary>
        /// Replays the pending-unlink segment from the boundary before the committed anchor and returns true only when
        /// every record parses, re-derives its own hash, links to the previous one and carries the rolling Merkle root,
        /// and the replay ends exactly where the anchor says. Reads the file's bytes: no checkpoint is consulted.
        /// </summary>
        private bool PendingUnlinkReplaysIntact(string file, WormRetentionAnchor anchor, CancellationToken cancellationToken, out bool unreadable)
        {
            unreadable = false;
            try
            {
                return ReplayPendingUnlinkSegment(file, anchor, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // An unreadable segment is never a clean replay: report it as not intact (and unreadable) instead of faulting.
                unreadable = true;
                return false;
            }
        }

        private bool ReplayPendingUnlinkSegment(string file, WormRetentionAnchor anchor, CancellationToken cancellationToken)
        {
            string prev = anchor.PriorPreviousEntryHash;
            string merkle = anchor.PriorRollingMerkleRoot;
            long count = anchor.PriorPurgedEntryCount;
            bool keyedSeen = anchor.PriorKeyedSeen;

            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan);
            using var reader = new StreamReader(fs, Encoding.UTF8);
            string? line;
            int scanned = 0;
            while ((line = reader.ReadLine()) != null)
            {
                if ((++scanned & 0x7F) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var entry = TryParse(line);
                if (entry == null || !ContinuesSealableChain(entry, prev, merkle, count, ref keyedSeen))
                {
                    return false;
                }

                prev = entry.TamperProofHash;
                merkle = entry.MerkleRoot;
                count++;
            }

            return WormRetentionAnchorStore.EndsAtCommittedAnchor(anchor, count, prev, merkle);
        }

        private void BlockAppendsForDamagedPendingSegment()
        {
            _startupCorruptionDetected = true;
            _appendBlockedReason =
                "The ledger segment left behind by an unfinished retention purge does not replay intact up to the committed purge anchor (it lost records, or was altered); refusing to append.";
        }

        /// <summary>
        /// True when the head state just recovered equals the boundary a committed retention anchor recorded for its
        /// pending-unlink file; otherwise appends stay blocked, because a receipt linked to a shortened file would be
        /// durable proof of a chain verification rejects.
        /// </summary>
        private bool BlockAppendsUnlessEndsAtAnchor(WormRetentionAnchor pendingUnlink)
        {
            if (WormRetentionAnchorStore.EndsAtCommittedAnchor(pendingUnlink, _totalEntryCount, _lastBlockHash, _currentMerkleRoot))
            {
                return true;
            }

            BlockAppendsForDamagedPendingSegment();
            return false;
        }

        /// <summary>
        /// Writes <c>.checkpoint.json</c> files for any completed historical ledger files (strictly older than
        /// <paramref name="utcToday"/>, or all files prior to the active file when <paramref name="utcToday"/> is null)
        /// that do not already have a valid matching checkpoint. Synchronizes against concurrent appends via <see cref="_lock"/>.
        /// </summary>
        public Task<int> SealCompletedDayCheckpointsAsync(DateOnly? utcToday = null, CancellationToken cancellationToken = default)
            => SealCompletedDayCheckpointsAsync(utcToday, cancellationToken, afterLockAcquired: null);

        /// <summary>
        /// As the public overload; <paramref name="afterLockAcquired"/> runs once the append lock is held and before any
        /// segment is read, so a test can cancel at exactly that point and prove the lock is still released.
        /// </summary>
        internal async Task<int> SealCompletedDayCheckpointsAsync(DateOnly? utcToday, CancellationToken cancellationToken, Action? afterLockAcquired)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                afterLockAcquired?.Invoke();
                return SealCompletedDayCheckpointsCore(utcToday, cancellationToken);
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <summary>
        /// Writes <c>.checkpoint.json</c> files for any completed historical ledger files (all files prior to the active file)
        /// that do not already have a valid matching checkpoint. Returns the number of checkpoints written.
        /// </summary>
        public int SealCompletedDayCheckpoints()
        {
            _lock.Wait();
            try
            {
                return SealCompletedDayCheckpointsCore(utcToday: null, CancellationToken.None);
            }
            finally
            {
                _lock.Release();
            }
        }

        private int SealCompletedDayCheckpointsCore(DateOnly? utcToday, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var files = GetLedgerFilesInOrder().ToList();
            if (files.Count == 0)
            {
                return 0;
            }

            if (!WormRetentionAnchorStore.TryLoadAnchor(_options.StorageDirectory, _hmacKey, out var anchor, out bool anchorCorrupt) || anchorCorrupt)
            {
                return 0;
            }

            if (!WormRetentionAnchorStore.ResolveStartBoundary(
                    anchor,
                    files,
                    out string prevHash,
                    out string merkleRoot,
                    out long totalCount,
                    out bool sealKeyedSeen))
            {
                return 0;
            }

            WormRetentionAnchor? pendingUnlink = anchor != null && WormRetentionAnchorStore.IsPendingUnlinkFile(anchor, files[0]) ? anchor : null;
            int lastCompletedIndex = files.Count - 2;
            if (utcToday.HasValue)
            {
                lastCompletedIndex = -1;
                for (int i = 0; i < files.Count; i++)
                {
                    if (LedgerFileOrder.TryParseDate(files[i], out DateOnly fileDay) && fileDay < utcToday.Value)
                    {
                        lastCompletedIndex = i;
                    }
                }
            }

            if (lastCompletedIndex < 0)
            {
                return 0;
            }

            int startIndex = 0;
            string boundaryHash = prevHash;

            // Same invariant as startup: nothing after a pending-unlink segment is sealed from a later checkpoint unless
            // that segment's bytes replay intact up to the committed anchor.
            if (pendingUnlink != null && !PendingUnlinkReplaysIntact(files[0], pendingUnlink, cancellationToken, out _))
            {
                return 0; // a damaged pending segment seals nothing, its own checkpoint included
            }

            for (int i = lastCompletedIndex; i >= 0; i--)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (TryLoadValidCheckpoint(files[i], out var cp))
                {
                    prevHash = cp.LastBlockHash;
                    merkleRoot = cp.CurrentMerkleRoot;
                    totalCount = cp.TotalEntryCount;
                    sealKeyedSeen |= CheckpointedPrefixIsKeyed(files, i, cp, boundaryHash);
                    startIndex = i + 1;
                    if (i == 0 && pendingUnlink != null &&
                        !WormRetentionAnchorStore.EndsAtCommittedAnchor(pendingUnlink, totalCount, prevHash, merkleRoot))
                    {
                        return 0; // sealed at a boundary the committed anchor does not record: seal nothing after it
                    }

                    break;
                }
            }

            int written = 0;
            bool sealable = true;
            for (int i = startIndex; i <= lastCompletedIndex; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string file = files[i];
                bool fileCorrupted = false;
                long fileLength;

                using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan))
                using (var reader = new StreamReader(fs, Encoding.UTF8))
                {
                    fileLength = fs.Length;
                    string? line;
                    int scannedLines = 0;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if ((++scannedLines & 0x7F) == 0)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                        }

                        if (string.IsNullOrWhiteSpace(line))
                        {
                            continue;
                        }

                        var entry = TryParse(line);
                        if (entry != null)
                        {
                            sealable = sealable && ContinuesSealableChain(entry, prevHash, merkleRoot, totalCount, ref sealKeyedSeen);
                            prevHash = entry.TamperProofHash;
                            merkleRoot = entry.MerkleRoot;
                            totalCount++;
                        }
                        else
                        {
                            fileCorrupted = true;
                        }
                    }
                }

                cancellationToken.ThrowIfCancellationRequested();
                sealable &= !fileCorrupted;

                // A segment left by a failed unlink is replayed from the prior boundary: sealing a prefix that ends before
                // the anchor's committed boundary would turn lost records into sealed history (and every successor with it).
                if (i == 0 && pendingUnlink != null &&
                    !WormRetentionAnchorStore.EndsAtCommittedAnchor(pendingUnlink, totalCount, prevHash, merkleRoot))
                {
                    sealable = false;
                }

                if (sealable && TryWriteCheckpoint(file, fileLength, prevHash, merkleRoot, totalCount))
                {
                    written++;
                }
            }

            return written;
        }

        /// <summary>Returns true if <paramref name="ledgerFilePath"/> has a valid matching sealed <c>.checkpoint.json</c> sidecar.</summary>
        public static bool HasValidSealedCheckpoint(string ledgerFilePath)
            => TryLoadValidCheckpoint(ledgerFilePath, out _);

        /// <summary>True when a checkpoint sidecar exists for the file, valid or not (a file with none was never sealed).</summary>
        internal static bool HasCheckpointSidecar(string ledgerFilePath) => File.Exists(GetCheckpointPath(ledgerFilePath));

        /// <summary>True when the file has no checkpoint sidecar, or a valid one that records this head and entry count.</summary>
        internal static bool CheckpointAgreesWith(string ledgerFilePath, string lastHash, long entryCount)
            => !File.Exists(GetCheckpointPath(ledgerFilePath))
               || (TryLoadValidCheckpoint(ledgerFilePath, out var checkpoint)
                   && string.Equals(checkpoint.LastBlockHash, lastHash, StringComparison.Ordinal)
                   && checkpoint.TotalEntryCount == entryCount);

        /// <summary>
        /// True when the file has a valid sealed checkpoint whose head, Merkle root and entry count equal the chain state
        /// a scan of the file ended at.
        /// </summary>
        internal static bool CheckpointMatchesScan(string ledgerFilePath, string lastHash, string merkleRoot, long entryCount)
            => TryLoadValidCheckpoint(ledgerFilePath, out var checkpoint)
               && string.Equals(checkpoint.LastBlockHash, lastHash, StringComparison.Ordinal)
               && string.Equals(checkpoint.CurrentMerkleRoot, merkleRoot, StringComparison.Ordinal)
               && checkpoint.TotalEntryCount == entryCount;

        private readonly record struct LedgerCheckpointData(
            string LedgerFileName,
            long FileLengthBytes,
            string LastBlockHash,
            string CurrentMerkleRoot,
            long TotalEntryCount);

        private static string GetCheckpointPath(string ledgerFilePath) => ledgerFilePath + ".checkpoint.json";

        private static string ComputeCheckpointIntegrityHash(
            string ledgerFileName,
            long fileLengthBytes,
            string lastBlockHash,
            string currentMerkleRoot,
            long totalEntryCount)
        {
            string canonical = FormattableString.Invariant(
                $"v1|{ledgerFileName}|{fileLengthBytes}|{lastBlockHash}|{currentMerkleRoot}|{totalEntryCount}");
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            return Convert.ToHexString(digest);
        }

        private static bool TryLoadValidCheckpoint(string ledgerFilePath, out LedgerCheckpointData checkpoint)
        {
            checkpoint = default;
            string checkpointPath = GetCheckpointPath(ledgerFilePath);
            if (!File.Exists(checkpointPath) || !File.Exists(ledgerFilePath))
            {
                return false;
            }

            try
            {
                long actualFileLength = new FileInfo(ledgerFilePath).Length;
                string expectedFileName = Path.GetFileName(ledgerFilePath);
                byte[] jsonBytes = File.ReadAllBytes(checkpointPath);
                using var doc = JsonDocument.Parse(jsonBytes);
                var root = doc.RootElement;

                if (!root.TryGetProperty("schemaVersion", out var vEl) || vEl.GetInt32() != 1)
                    return false;
                if (!root.TryGetProperty("ledgerFileName", out var nameEl) || nameEl.GetString() != expectedFileName)
                    return false;
                if (!root.TryGetProperty("fileLengthBytes", out var lenEl) || lenEl.GetInt64() != actualFileLength)
                    return false;

                string? lastHash = root.TryGetProperty("lastBlockHash", out var lhEl) ? lhEl.GetString() : null;
                string? merkle = root.TryGetProperty("currentMerkleRoot", out var mrEl) ? mrEl.GetString() : null;
                if (string.IsNullOrEmpty(lastHash) || string.IsNullOrEmpty(merkle))
                    return false;
                if (!root.TryGetProperty("totalEntryCount", out var cntEl))
                    return false;
                long totalCount = cntEl.GetInt64();
                if (totalCount < 0)
                    return false;

                string? integrity = root.TryGetProperty("checkpointIntegrityHash", out var ihEl) ? ihEl.GetString() : null;
                string expectedIntegrity = ComputeCheckpointIntegrityHash(expectedFileName, actualFileLength, lastHash, merkle, totalCount);
                if (!string.Equals(integrity, expectedIntegrity, StringComparison.OrdinalIgnoreCase))
                    return false;

                checkpoint = new LedgerCheckpointData(expectedFileName, actualFileLength, lastHash, merkle, totalCount);
                return true;
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or FormatException or InvalidOperationException)
            {
                return false;
            }
        }

        private static bool TryWriteCheckpoint(
            string ledgerFilePath,
            long fileLengthBytes,
            string lastBlockHash,
            string currentMerkleRoot,
            long totalEntryCount)
        {
            string ledgerFileName = Path.GetFileName(ledgerFilePath);
            string integrity = ComputeCheckpointIntegrityHash(ledgerFileName, fileLengthBytes, lastBlockHash, currentMerkleRoot, totalEntryCount);
            string checkpointPath = GetCheckpointPath(ledgerFilePath);
            // Per writer: two sealers of the same directory (for example two archive runs) must not open or clean up
            // each other's temporary file.
            string tempPath = checkpointPath + "." + Guid.NewGuid().ToString("N") + ".tmp";

            // Only seal a file that has never been sealed. An existing checkpoint that no longer matches is the record
            // of what the file held (for example before its last whole records were lost): keep it so the
            // discrepancy stays visible to verification, archiving and purge instead of sealing over it.
            if (File.Exists(checkpointPath))
            {
                return false;
            }

            try
            {
                using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var writer = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = true }))
                {
                    writer.WriteStartObject();
                    writer.WriteNumber("schemaVersion", 1);
                    writer.WriteString("ledgerFileName", ledgerFileName);
                    writer.WriteNumber("fileLengthBytes", fileLengthBytes);
                    writer.WriteString("lastBlockHash", lastBlockHash);
                    writer.WriteString("currentMerkleRoot", currentMerkleRoot);
                    writer.WriteNumber("totalEntryCount", totalEntryCount);
                    writer.WriteString("checkpointIntegrityHash", integrity);
                    writer.WriteEndObject();
                    writer.Flush();
                    fs.Flush(flushToDisk: true);
                }

                File.Move(tempPath, checkpointPath, overwrite: false);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (Exception cleanupEx) when (cleanupEx is IOException or UnauthorizedAccessException)
                {
                    // Best effort: a stale temp file is never read as a checkpoint.
                }

                return false;
            }
        }

        /// <summary>
        /// Whether the history a checkpoint seals already contains keyed (v3) entries, so sealing resumed from it must
        /// still reject an unkeyed entry. A sealed prefix never downgrades, so its last entry decides. Checkpoints do
        /// not record this, so it fails toward keyed when that entry cannot be read or does not match the checkpoint
        /// (which only keeps later unkeyed entries unsealed). An empty checkpointed segment (for example after a rolled
        /// back first append of the day) ends where the last non-empty segment before it ends; when every surviving
        /// segment up to it is empty, its head must be the retention boundary, whose keyed state the caller already holds.
        /// </summary>
        private static bool CheckpointedPrefixIsKeyed(
            IReadOnlyList<string> files,
            int checkpointIndex,
            LedgerCheckpointData checkpoint,
            string boundaryHash)
        {
            try
            {
                for (int i = checkpointIndex; i >= 0; i--)
                {
                    var tail = ReadLastEntriesFromFile(files[i], 1);
                    if (tail.Count > 0)
                    {
                        return tail[0].HashVersion == KeyedHashVersion
                            || !string.Equals(tail[0].TamperProofHash, checkpoint.LastBlockHash, StringComparison.Ordinal);
                    }
                }

                return checkpoint.TotalEntryCount > 0
                    && !string.Equals(checkpoint.LastBlockHash, boundaryHash, StringComparison.Ordinal);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return true;
            }
        }

        private void WarmRecentWindowFromHistory(IReadOnlyList<string> files, int upToIndex, int maxEntries)
        {
            if (maxEntries <= 0 || upToIndex < 0)
            {
                return;
            }

            var collected = new List<TumLogEntry>();
            for (int idx = upToIndex; idx >= 0 && collected.Count < maxEntries; idx--)
            {
                int remaining = maxEntries - collected.Count;
                var fileTail = ReadLastEntriesFromFile(files[idx], remaining);
                if (fileTail.Count > 0)
                {
                    collected.InsertRange(0, fileTail);
                }
            }

            int skip = Math.Max(0, collected.Count - maxEntries);
            for (int i = skip; i < collected.Count; i++)
            {
                AddToRecentWindow(collected[i]);
            }
        }

        private static List<TumLogEntry> ReadLastEntriesFromFile(string filePath, int maxEntries)
        {
            if (maxEntries <= 0 || !File.Exists(filePath))
            {
                return new List<TumLogEntry>();
            }

            long fileLength = new FileInfo(filePath).Length;
            long windowBytes = Math.Max(65_536L, Math.Min((long)maxEntries, 4096L) * 2048L);

            while (true)
            {
                long offset = Math.Max(0L, fileLength - windowBytes);
                var entries = new List<TumLogEntry>();

                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan))
                {
                    fs.Seek(offset, SeekOrigin.Begin);
                    using var reader = new StreamReader(fs, Encoding.UTF8);

                    if (offset > 0)
                    {
                        _ = reader.ReadLine(); // discard partial first line after mid-file seek
                    }

                    string? line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if (string.IsNullOrWhiteSpace(line))
                        {
                            continue;
                        }

                        var entry = TryParse(line);
                        if (entry != null)
                        {
                            entries.Add(entry);
                        }
                    }
                }

                if (entries.Count >= maxEntries || offset == 0)
                {
                    if (entries.Count > maxEntries)
                    {
                        entries.RemoveRange(0, entries.Count - maxEntries);
                    }
                    return entries;
                }

                // Expand window if fewer than maxEntries fit (e.g. very large payload > 65 KB).
                windowBytes *= 4;
            }
        }

        /// <inheritdoc />
        /// <remarks>Reads the ledger files directly, so it is not limited by the recent-entry cache. Unparsable lines
        /// are skipped (verification reports them). ponytail: a full-file scan per call; only start-up uses it.</remarks>
        /// <summary>
        /// Streams only the verified prefix of the ledger: replay stops at the first record whose hash, previous-hash
        /// link or Merkle root does not check out (or that cannot be parsed, or downgrades from keyed hashing), so an
        /// edited record can never seed state such as correlation windows. Losing the rest of a tampered ledger only
        /// loses warm-up, never invents events.
        /// </summary>
        public IEnumerable<TumLogEntry> ReadSealedEntries()
        {
            if (_boundaryCorrupt)
            {
                yield break;
            }

            string expectedPrev = GenesisHash;
            string rollingMerkle = GenesisHash;
            bool keyedSeen = false;
            long entryIndex = 0;
            foreach (string file in GetLedgerFilesInOrder())
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan);
                using var reader = new StreamReader(fs, Encoding.UTF8);

                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    var entry = TryParse(line);
                    if (entry == null)
                    {
                        yield break;
                    }

                    rollingMerkle = ComputeMerkleNode(rollingMerkle, entry.TamperProofHash);
                    if (!IsLinkedEntry(entry, expectedPrev, rollingMerkle) ||
                        (keyedSeen && entry.HashVersion != KeyedHashVersion) ||
                        !MeetsHashVersionPolicy(entry.HashVersion, entryIndex, _options.MinimumHashVersion, _keyBoundary))
                    {
                        yield break;
                    }

                    keyedSeen |= entry.HashVersion == KeyedHashVersion;
                    expectedPrev = entry.TamperProofHash;
                    entryIndex++;
                    yield return entry;
                }
            }
        }

        /// <summary>The check an entry must pass before a checkpoint may be built on it.</summary>
        private bool ContinuesSealableChain(TumLogEntry entry, string previousHash, string rollingMerkle, long entryIndex, ref bool keyedSeen)
        {
            if ((keyedSeen && entry.HashVersion != KeyedHashVersion) ||
                !MeetsHashVersionPolicy(entry.HashVersion, entryIndex, _options.MinimumHashVersion, _keyBoundary))
            {
                return false;
            }

            keyedSeen |= entry.HashVersion == KeyedHashVersion;
            return IsLinkedEntry(entry, previousHash, ComputeMerkleNode(rollingMerkle, entry.TamperProofHash));
        }

        private static bool MeetsHashVersionPolicy(
            int hashVersion,
            long entryIndex,
            int? minimumHashVersion,
            WormKeyBoundary? keyBoundary)
        {
            int requiredVersion = minimumHashVersion ?? 0;
            if (keyBoundary != null && entryIndex >= keyBoundary.LegacyEntryCount)
            {
                requiredVersion = Math.Max(requiredVersion, KeyedHashVersion);
            }

            return hashVersion >= requiredVersion;
        }

        private void LoadOrValidateKeyBoundaryBeforeLoad()
        {
            if (_options.MinimumHashVersion >= KeyedHashVersion && _hmacKey == null)
            {
                _startupCorruptionDetected = true;
                _appendBlockedReason =
                    "MinimumHashVersion requires keyed hashing (v3), but no LedgerHmacKey is configured; refusing to append.";
            }

            if (_hmacKey == null)
            {
                return;
            }

            if (!TryLoadKeyBoundary(_options.StorageDirectory, _hmacKey, out var boundary, out bool corrupt) || corrupt)
            {
                _boundaryCorrupt = true;
                _startupCorruptionDetected = true;
                _appendBlockedReason =
                    "The keyed ledger migration boundary cannot be verified (wrong LedgerHmacKey or tampering); refusing to append.";
                return;
            }

            _keyBoundary = boundary;
        }

        private void FinalizeKeyBoundaryAfterLoad()
        {
            if (_hmacKey == null || _keyBoundary != null || _boundaryCorrupt)
            {
                return;
            }

            if (_totalEntryCount > 0 && (_startupCorruptionDetected || _anyKeyedEntryLoaded))
            {
                _boundaryCorrupt = true;
                _startupCorruptionDetected = true;
                _appendBlockedReason =
                    "The keyed ledger migration boundary is missing for an existing keyed or corrupted ledger; refusing to append.";
                return;
            }

            var boundary = new WormKeyBoundary
            {
                LegacyEntryCount = _totalEntryCount,
                LegacyLastBlockHash = _lastBlockHash,
                LegacyMerkleRoot = _currentMerkleRoot,
                CreatedAtUtc = DateTimeOffset.UtcNow
            };
            boundary.HmacHex = boundary.ComputeHmacHex(_hmacKey);
            PersistKeyBoundary(_options.StorageDirectory, boundary);
            _keyBoundary = boundary;
        }

        private static bool TryLoadKeyBoundary(
            string storageDirectory,
            byte[]? hmacKey,
            out WormKeyBoundary? boundary,
            out bool corrupt)
        {
            boundary = null;
            corrupt = false;
            if (string.IsNullOrWhiteSpace(storageDirectory))
            {
                return true;
            }

            string path = Path.Combine(storageDirectory, WormKeyBoundary.BoundaryFileName);
            if (!File.Exists(path))
            {
                return true;
            }

            if (hmacKey == null)
            {
                corrupt = true;
                return false;
            }

            try
            {
                string json = File.ReadAllText(path, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize(json, TumLogJsonSerializerContext.Default.WormKeyBoundary);
                if (parsed == null || !parsed.VerifyHmac(hmacKey))
                {
                    corrupt = true;
                    return false;
                }

                boundary = parsed;
                return true;
            }
            catch (Exception)
            {
                corrupt = true;
                return false;
            }
        }

        private static void PersistKeyBoundary(string storageDirectory, WormKeyBoundary boundary)
        {
            string path = Path.Combine(storageDirectory, WormKeyBoundary.BoundaryFileName);
            string tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
            try
            {
                byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(boundary, TumLogJsonSerializerContext.Default.WormKeyBoundary);
                using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(flushToDisk: true);
                }

                File.Move(tempPath, path, overwrite: true);
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { }
                }
            }
        }

        /// <summary>The entry's own hash re-derives, it links to the previous one, and its Merkle root is the rolling one.</summary>
        private bool IsLinkedEntry(TumLogEntry entry, string expectedPrev, string rollingMerkle)
            => IsLinkedEntry(entry, _hmacKey, expectedPrev, rollingMerkle);

        private static bool IsLinkedEntry(TumLogEntry entry, byte[]? hmacKey, string expectedPrev, string rollingMerkle)
            => TryComputeEntryHash(entry, hmacKey, out string expectedEntryHash) &&
               string.Equals(entry.PreviousEntryHash, expectedPrev, StringComparison.Ordinal) &&
               string.Equals(entry.TamperProofHash, expectedEntryHash, StringComparison.Ordinal) &&
               string.Equals(entry.MerkleRoot, rollingMerkle, StringComparison.Ordinal);

        private IEnumerable<string> GetLedgerFilesInOrder()
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                return Array.Empty<string>();
            }

            return LedgerFileOrder.Sort(Directory.GetFiles(_options.StorageDirectory, "tumlog_*.jsonl"));
        }

        private static TumLogEntry? TryParse(string line)
        {
            try
            {
                return JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
            }
            catch (JsonException)
            {
                return null;
            }
        }

        /// <summary>
        /// Appends to the recent window, trimming in batches (25% slack) so the cost of shifting the
        /// list is amortized O(1) per append instead of O(capacity).
        /// </summary>
        private void AddToRecentWindow(TumLogEntry entry)
        {
            _recentEntries.Add(entry);
            int slack = Math.Max(1, _recentCapacity / 4);

            // Compare the excess instead of computing capacity + slack, which overflows for very large capacities.
            if (_recentEntries.Count - _recentCapacity > slack)
            {
                _recentEntries.RemoveRange(0, _recentEntries.Count - _recentCapacity);
            }
        }


        /// <summary>
        /// Computes the entry hash under the format recorded in <see cref="TumLogEntry.HashVersion"/>.
        /// Fails closed for unsupported versions or malformed null elements.
        /// Downgrading an entry's version does not help an attacker: the v1 and v2 digests of an entry differ,
        /// so the stored hash, or the next entry's <c>PreviousEntryHash</c>, stops matching.
        /// </summary>
        private string ComputeEntryHash(TumLogEntry entry)
        {
            if (!TryComputeEntryHash(entry, out string hash))
            {
                throw new InvalidOperationException($"Cannot hash ledger entry with unsupported version {entry.HashVersion} or null detection elements.");
            }

            return hash;
        }

        /// <summary>
        /// v3 entries need the ledger key: without it (or with a different key) they cannot be verified and the
        /// chain fails closed. v1/v2 entries verify with plain SHA-256 as before.
        /// </summary>
        private bool TryComputeEntryHash(TumLogEntry entry, out string computedHash)
            => TryComputeEntryHash(entry, _hmacKey, out computedHash);

        /// <summary>
        /// Computes the expected entry digest for verification (v1/v2 SHA-256, v3 HMAC-SHA256).
        /// Fails closed for unsupported hash versions, missing HMAC key on v3 entries, or malformed elements.
        /// </summary>
        public static bool TryComputeEntryHash(TumLogEntry entry, byte[]? hmacKey, out string computedHash)
        {
            ArgumentNullException.ThrowIfNull(entry);
            string? payload = entry.HashVersion switch
            {
                0 or 1 => HashPayloadV1(entry),
                2 or KeyedHashVersion => TryHashPayloadV2(entry),
                _ => null
            };

            if (string.IsNullOrEmpty(payload) || (entry.HashVersion == KeyedHashVersion && hmacKey == null))
            {
                computedHash = string.Empty;
                return false;
            }

            byte[] data = Encoding.UTF8.GetBytes(payload);
            byte[] hash = entry.HashVersion == KeyedHashVersion
                ? HMACSHA256.HashData(hmacKey!, data)
                : SHA256.HashData(data);
            computedHash = Convert.ToHexString(hash).ToLowerInvariant();
            return true;
        }

        /// <summary>Original format. Kept byte-for-byte so existing ledgers still verify.</summary>
        private static string HashPayloadV1(TumLogEntry entry)
        {
            string statusCode = entry.StatusCode.HasValue
                ? entry.StatusCode.Value.ToString(CultureInfo.InvariantCulture)
                : string.Empty;

            return string.Join("|",
                EscapeHashField(entry.LogId),
                entry.TimestampUtc.UtcTicks.ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.EventName),
                ((int)entry.Category).ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.ClientIp),
                EscapeHashField(entry.UserId),
                EscapeHashField(entry.RequestPath),
                EscapeHashField(entry.HttpMethod),
                statusCode,
                EscapeHashField(entry.StandardAction),
                EscapeHashField(entry.PayloadSanitized),
                ((uint)entry.ComplianceFlags).ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.PreviousEntryHash));
        }

        /// <summary>
        /// v2 seals every evidentiary field. Deliberately excluded:
        /// <list type="bullet">
        /// <item><c>TamperProofHash</c>/<c>MerkleRoot</c>: outputs of this computation.</item>
        /// <item><c>DispatchedSinks</c>/<c>FailedSinks</c>: delivery status, updated after the entry is sealed.</item>
        /// <item><c>RawSnippet</c> of PII/leak detections: unmasked values that must not be committed to the
        /// seal (and should not be persisted); the masked/redacted snippets are sealed instead.</item>
        /// </list>
        /// Fields are length-prefixed and numbers use invariant, round-trippable formatting.
        /// </summary>
        private static string? TryHashPayloadV2(TumLogEntry entry)
        {
            var sb = new StringBuilder(512);
            void Field(string? value) => sb.Append(EscapeHashField(value)).Append('|');
            void Number(long value) => Field(value.ToString(CultureInfo.InvariantCulture));

            Field("v2");
            Field(entry.LogId);
            Number(entry.TimestampUtc.UtcTicks);
            Field(entry.EventName);
            Number((int)entry.Category);
            Field(entry.Severity);
            Field(entry.ApplicationName);
            Field(entry.Environment);
            Field(entry.UserId);
            Field(entry.ClientIp);
            Field(entry.RequestPath);
            Field(entry.HttpMethod);
            Field(entry.StatusCode?.ToString(CultureInfo.InvariantCulture));
            Field(entry.ExecutionDurationMs.ToString("R", CultureInfo.InvariantCulture));
            Field(entry.PayloadSanitized);
            Number(entry.PiiRedactedCount);
            Field(entry.CorrelationId);
            Field(entry.StandardAction);
            Number((int)entry.DefenseModeApplied);
            Number((uint)entry.ComplianceFlags);

            var pii = entry.RedactedDetails ?? new List<PiiDetectionResult>();
            Number(pii.Count);
            foreach (var d in pii)
            {
                if (d is null) return null;
                Number((int)d.Type);
                Field(d.MaskedSnippet);
                Field(d.ConfidenceScore.ToString("R", CultureInfo.InvariantCulture));
                Number(d.CharacterOffset);
            }

            var threats = entry.SecurityThreats ?? new List<SecurityThreatAlert>();
            Number(threats.Count);
            foreach (var t in threats)
            {
                if (t is null) return null;
                Number((int)t.ThreatType);
                Field(t.Severity);
                Field(t.MatchedPattern);
                Field(t.SuspiciousSnippet);
                Field(t.MitigationAction);
                Field(t.SourceIp);
                Number(t.TimestampUtc.UtcTicks);
            }

            var leaks = entry.OutboundLeaks ?? new List<OutboundLeakDetection>();
            Number(leaks.Count);
            foreach (var l in leaks)
            {
                if (l is null) return null;
                Number((int)l.LeakType);
                Field(l.MatchedPattern);
                Field(l.RedactedSnippet);
                Field(l.Severity);
                Number(l.TimestampUtc.UtcTicks);
            }

            // Structured attributes are sealed only when present, so entries without them (every entry written
            // before attributes existed) keep their v2 hash. Ordinal key order makes the payload deterministic.
            if (entry.Attributes is { Count: > 0 } attributes)
            {
                Field("attributes");
                Number(attributes.Count);
                foreach (var (key, value) in attributes.OrderBy(a => a.Key, StringComparer.Ordinal))
                {
                    Field(key);
                    Field(value);
                }
            }

            Field(entry.PreviousEntryHash);
            return sb.ToString();
        }

        private static string EscapeHashField(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "0:";
            }

            return $"{value.Length.ToString(CultureInfo.InvariantCulture)}:{value}";
        }

        internal static string ComputeMerkleNode(string leftHash, string rightHash)
        {
            string combined = $"{leftHash}:{rightHash}";
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(combined));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        private static string ComputeBinaryMerkleRoot(IReadOnlyList<string> leafHashes)
        {
            if (leafHashes.Count == 0)
            {
                return GenesisHash;
            }

            var currentLevel = new List<string>(leafHashes);
            while (currentLevel.Count > 1)
            {
                var nextLevel = new List<string>((currentLevel.Count + 1) / 2);
                for (int i = 0; i < currentLevel.Count; i += 2)
                {
                    string left = currentLevel[i];
                    string right = (i + 1 < currentLevel.Count) ? currentLevel[i + 1] : currentLevel[i];
                    nextLevel.Add(ComputeMerkleNode(left, right));
                }

                currentLevel = nextLevel;
            }

            return currentLevel[0];
        }

        private void EnsureStorageDirectoryExists()
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                Directory.CreateDirectory(_options.StorageDirectory);
            }
        }

        private static readonly byte[] NewLineBytes = Encoding.UTF8.GetBytes(Environment.NewLine);

        /// <summary>UTF-8 without a preamble, so a reader opened mid-file never strips a BOM-looking prefix.</summary>
        private static readonly UTF8Encoding ResumedUtf8 = new(encoderShouldEmitUTF8Identifier: false);

        /// <summary>
        /// Appends a batch of complete JSONL lines and fsyncs once. Not cancellable: entries in the batch were already
        /// promised to their callers, and a half-written batch is exactly what this must avoid.
        /// </summary>
        private async Task PersistBatchToFileAsync(ReadOnlyMemory<byte> lines)
        {
            EnsureStorageDirectoryExists();
            string dateFile = Path.Combine(_options.StorageDirectory, LedgerFileOrder.FileNameFor(DateTime.UtcNow));

            var fs = new FileStream(
                dateFile,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read,
                64 * 1024,
                FileOptions.Asynchronous);
            long startLength = fs.Length;
            Exception? failure = null;
            try
            {
                await WriteAndSyncAsync(fs, lines).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                failure = ex;
            }

            try
            {
                // After a successful Flush(true) nothing is buffered, so closing cannot change what is durable; after a
                // failure, closing may retry the buffered write and throw again - either way reconciliation still runs.
                await fs.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Success path: already durable, so reporting failure would orphan acknowledged-on-disk lines.
            }

            if (failure != null)
            {
                // The batch is not acknowledged, so none of its bytes may stay: a later batch chains from the old head
                // and would leave unlinked lines behind it. Cut the file back to its pre-batch length.
                ReconcileAfterFailedWrite(dateFile, startLength);
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
            }
        }

        /// <summary>
        /// Writes the batch and makes it durable (<c>Flush(true)</c>). Overridable so storage failures between the
        /// write and the fsync can be exercised; implementations must leave durability to this method.
        /// </summary>
        protected virtual async Task WriteAndSyncAsync(FileStream stream, ReadOnlyMemory<byte> lines)
        {
            await stream.WriteAsync(lines).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
            stream.Flush(flushToDisk: true);
        }

        /// <summary>Truncates the day file to its pre-batch length; if that fails, appends stay blocked (fail closed).</summary>
        private void ReconcileAfterFailedWrite(string path, long preBatchLength)
        {
            try
            {
                using var repair = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.Read);
                if (repair.Length > preBatchLength)
                {
                    repair.SetLength(preBatchLength);
                    repair.Flush(flushToDisk: true);
                }
            }
            catch (Exception ex)
            {
                _appendBlockedReason =
                    $"A failed ledger write could not be rolled back ({ex.Message}); appends are blocked until the ledger file is repaired and the service restarted.";
            }
        }
    }
}
