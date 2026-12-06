// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Keeps a columnar sink (ClickHouse, DuckDB) as a projection of the WORM ledger: reads ledger entries
    /// after a persisted checkpoint, writes them as one batch, and advances the checkpoint only after the
    /// sink accepted the batch. Anything written while the sink was unreachable, or before its table
    /// existed, is delivered once it recovers. A crash between the insert and the checkpoint write re-sends
    /// that batch, so sinks must be idempotent per <c>log_id</c> (ClickHouse uses ReplacingMergeTree).
    /// </summary>
    public sealed class ColumnarLedgerReplicator
    {
        private readonly IColumnarSinkAdapter _sink;
        private readonly LedgerFileReader _reader;
        private readonly string _checkpointPath;
        private readonly int _batchSize;
        private readonly ILogger _logger;
        private readonly SemaphoreSlim _gate = new(1, 1);
        private bool _initialized;
        private GateRelease? _pauseLease;   // the live PauseAsync holder; null while a batch (or nobody) owns the gate
        private bool _resetPending;         // a reset started but has not finished: never resume from the old checkpoint

        public const int MaxBatchSize = 100_000;

        public ColumnarLedgerReplicator(
            IColumnarSinkAdapter sink,
            LedgerFileReader reader,
            string checkpointPath,
            int batchSize = 5000,
            ILogger<ColumnarLedgerReplicator>? logger = null)
        {
            _sink = sink ?? throw new ArgumentNullException(nameof(sink));
            _reader = reader ?? throw new ArgumentNullException(nameof(reader));
            _checkpointPath = checkpointPath ?? throw new ArgumentNullException(nameof(checkpointPath));
            if (batchSize < 1) throw new ArgumentOutOfRangeException(nameof(batchSize));
            _batchSize = Math.Min(batchSize, MaxBatchSize);
            _logger = logger ?? (ILogger)NullLogger<ColumnarLedgerReplicator>.Instance;
            _resetPending = File.Exists(ResetMarkerPath);
            Checkpoint = _resetPending ? null : LoadCheckpoint();
        }

        public StorageSinkType SinkType => _sink.SinkType;

        public int BatchSize => _batchSize;

        /// <summary>Ledger position replicated so far (null: nothing yet).</summary>
        public LedgerPosition? Checkpoint { get; private set; }

        /// <summary>
        /// Replicates at most one batch. Returns the number of entries written; a value below
        /// <see cref="BatchSize"/> means the sink has caught up with the ledger.
        /// Throws if the sink is unreachable; the checkpoint is then unchanged and the batch is retried.
        /// </summary>
        public async Task<int> ReplicateBatchAsync(CancellationToken cancellationToken = default)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await ReplicateBatchLockedAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }

        /// <summary>
        /// Stops replication until the returned handle is disposed: waits for an in-flight batch to finish and
        /// keeps new ones from starting. A ledger purge holds this so no batch can re-insert purged rows.
        /// </summary>
        public async Task<IAsyncDisposable> PauseAsync(CancellationToken cancellationToken = default)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            return _pauseLease = new GateRelease(this);
        }

        private string ResetMarkerPath => _checkpointPath + ".reset-pending";

        /// <summary>
        /// Empties the sink and forgets the checkpoint, so the projection matches a purged ledger and later
        /// replication starts from the beginning of whatever the ledger then holds. Call only while paused.
        /// </summary>
        /// <exception cref="InvalidOperationException">Replication is not paused.</exception>
        public async Task ResetProjectionAsync(CancellationToken cancellationToken = default)
        {
            // A batch also holds the gate; only a live pause lease means no batch can save a stale checkpoint after this.
            if (Volatile.Read(ref _pauseLease) == null)
            {
                throw new InvalidOperationException("Pause replication (PauseAsync) before resetting the projection.");
            }

            // Durable intent first: if truncation succeeds but the checkpoint cannot be removed (or we crash), the
            // marker makes both this instance and a restart redo the reset instead of resuming from the old position.
            // Pending first: if even the marker write fails, the next batch in this process still finishes the reset.
            _resetPending = true;
            Checkpoint = null;
            await CompleteResetAsync(cancellationToken).ConfigureAwait(false);
            _logger.LogWarning("Reset {Sink} projection and replication checkpoint (ledger purge).", _sink.SinkType);
        }

        private void WriteResetMarker()
        {
            string? dir = Path.GetDirectoryName(ResetMarkerPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // Flushed to the device before truncation starts: a host crash must not lose the marker while the sink is
            // already empty and the old checkpoint still on disk.
            // ponytail: the directory entry is not fsynced (no portable .NET API); add a platform call if that matters.
            using var marker = new FileStream(ResetMarkerPath, FileMode.Create, FileAccess.Write, FileShare.None);
            marker.Write(System.Text.Encoding.UTF8.GetBytes(DateTimeOffset.UtcNow.ToString("O")));
            marker.Flush(flushToDisk: true);
        }

        private async Task CompleteResetAsync(CancellationToken cancellationToken)
        {
            WriteResetMarker();   // durable before every truncate attempt (idempotent rewrite on retries)
            await _sink.TruncateAsync(cancellationToken).ConfigureAwait(false);
            File.Delete(_checkpointPath);   // no-op when absent
            File.Delete(ResetMarkerPath);
            _resetPending = false;
        }

        private sealed class GateRelease : IAsyncDisposable
        {
            private ColumnarLedgerReplicator? _owner;

            public GateRelease(ColumnarLedgerReplicator owner) => _owner = owner;

            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _owner, null) is { } owner)
                {
                    Interlocked.CompareExchange(ref owner._pauseLease, null, this);
                    owner._gate.Release();
                }

                return ValueTask.CompletedTask;
            }
        }

        private async Task<int> ReplicateBatchLockedAsync(CancellationToken cancellationToken)
        {
            if (!_initialized)
            {
                await _sink.InitializeAsync(cancellationToken).ConfigureAwait(false);
                _initialized = true;
            }

            if (_resetPending)
            {
                _logger.LogWarning("Finishing an interrupted {Sink} projection reset before replicating.", _sink.SinkType);
                await CompleteResetAsync(cancellationToken).ConfigureAwait(false);
            }

            var result = await _reader.ReadAsync(Checkpoint, _batchSize, cancellationToken).ConfigureAwait(false);
            if (result.SkippedLines > 0)
            {
                _logger.LogWarning("Skipped {Count} unparseable ledger line(s) while replicating to {Sink}; run chain verification.",
                    result.SkippedLines, _sink.SinkType);
            }

            if (result.Entries.Count > 0)
            {
                int written = await _sink.IngestBatchAsync(result.Entries, cancellationToken).ConfigureAwait(false);
                if (written != result.Entries.Count)
                {
                    throw new InvalidOperationException(
                        $"{_sink.SinkType} accepted {written} of {result.Entries.Count} entries; checkpoint not advanced.");
                }
            }

            if (result.Next != null && result.Next != Checkpoint)
            {
                SaveCheckpoint(result.Next);
                Checkpoint = result.Next;
            }

            return result.Entries.Count;
        }

        private LedgerPosition? LoadCheckpoint()
        {
            if (!File.Exists(_checkpointPath))
            {
                _logger.LogInformation("No replication checkpoint at {Path}; {Sink} will receive the retained ledger from the start.",
                    _checkpointPath, _sink.SinkType);
                return null;
            }

            try
            {
                return JsonSerializer.Deserialize(File.ReadAllText(_checkpointPath), TumLogJsonSerializerContext.Default.LedgerPosition);
            }
            catch (JsonException ex)
            {
                // Re-replicating from the start is safe (idempotent sink); losing data is not.
                _logger.LogWarning(ex, "Unreadable replication checkpoint {Path}; replicating {Sink} from the start of the ledger.",
                    _checkpointPath, _sink.SinkType);
                return null;
            }
        }

        private void SaveCheckpoint(LedgerPosition position)
        {
            string? dir = Path.GetDirectoryName(_checkpointPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // Write-then-rename so a crash never leaves a half-written checkpoint.
            string temp = _checkpointPath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(position, TumLogJsonSerializerContext.Default.LedgerPosition));
            File.Move(temp, _checkpointPath, overwrite: true);
        }
    }
}
