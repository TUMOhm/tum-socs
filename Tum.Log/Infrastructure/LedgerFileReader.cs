// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// A byte position in the WORM ledger: just after the last fully consumed line of <see cref="FileName"/>.
    /// <see cref="Fingerprint"/> identifies the file's content (hash of its first line) so a file deleted and
    /// recreated under the same name (admin purge) is read from the start instead of from a stale offset.
    /// </summary>
    public sealed record LedgerPosition(string FileName, long Offset, string? Fingerprint = null);

    /// <summary>Entries read from the ledger and the position to resume from.</summary>
    /// <param name="Entries">Parsed entries in ledger order.</param>
    /// <param name="Next">Position after the last consumed line; unchanged input position if nothing was consumed.</param>
    /// <param name="SkippedLines">Non-empty lines that could not be parsed (corruption is reported by chain verification).</param>
    public sealed record LedgerReadResult(IReadOnlyList<TumLogEntry> Entries, LedgerPosition? Next, int SkippedLines);

    /// <summary>
    /// Reads the append-only <c>tumlog_*.jsonl</c> ledger files from a <see cref="LedgerPosition"/>, so consumers
    /// (columnar replication) can tail the ledger without holding it in memory. Only complete lines are
    /// consumed: a line still being written by the ledger is left for the next read.
    /// </summary>
    public sealed class LedgerFileReader
    {
        public const string FilePattern = "tumlog_*.jsonl";
        private const int ChunkSize = 64 * 1024;
        private const int MaxFingerprintLineBytes = 1024 * 1024;

        private readonly string _directory;

        public LedgerFileReader(string directory)
        {
            _directory = directory ?? throw new ArgumentNullException(nameof(directory));
        }

        public async Task<LedgerReadResult> ReadAsync(LedgerPosition? from, int maxEntries, CancellationToken cancellationToken = default)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);

            var files = Directory.Exists(_directory)
                ? Directory.GetFiles(_directory, FilePattern)
                    .Select(f => Path.GetFileName(f)!)
                    .OrderBy(f => f, LedgerFileOrder.Comparer)
                    .ToList()
                : new List<string>();

            var entries = new List<TumLogEntry>();
            int skipped = 0;
            LedgerPosition? position = from;

            int index = StartIndex(files, from, out bool resumesInFile);
            for (; index < files.Count && entries.Count < maxEntries; index++, resumesInFile = false)
            {
                string name = files[index];
                string path = Path.Combine(_directory, name);

                // One handle per file: the checkpoint is validated against, read from, and re-fingerprinted from the
                // same file, so a purge that replaces the path mid-read can't pair one file's offset with another's
                // fingerprint (which would make the next pass skip the replacement's rows).
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                    ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);

                long offset = 0;
                if (resumesInFile)
                {
                    // Same name but different content (recreated, e.g. after an admin purge) or shorter than the
                    // checkpoint: the offset belongs to a file that no longer exists, so start this file over.
                    bool recreated = from!.Fingerprint != null &&
                                     !string.Equals(from.Fingerprint, ComputeFingerprint(fs), StringComparison.Ordinal);
                    offset = !recreated && from.Offset <= fs.Length ? from.Offset : 0;
                }

                var state = new ScanState(maxEntries - entries.Count, offset, entries);
                bool reachedEnd = await ReadFileAsync(fs, state, cancellationToken).ConfigureAwait(false);
                skipped += state.Skipped;

                // Keep the incoming position when nothing moved (avoids re-hashing on every idle poll).
                bool unchanged = position != null && position.FileName == name &&
                                 position.Offset == offset && state.Consumed == offset;
                position = unchanged
                    ? position
                    : new LedgerPosition(name, state.Consumed, state.Consumed > 0 ? ComputeFingerprint(fs) : null);

                bool isLastFile = index == files.Count - 1;
                if (!reachedEnd || (state.HasPartialLine && isLastFile))
                {
                    // Batch is full, or the newest file ends mid-write: resume here next time.
                    break;
                }

                // A partial tail in an older file can never be completed (the ledger has moved on),
                // so it is left behind and reading continues with the next file.
            }

            return new LedgerReadResult(entries, position, skipped);
        }

        /// <param name="files">The ordered list of ledger file names.</param>
        /// <param name="from">The optional ledger position to resume from.</param>
        /// <param name="resumesInFile">True when the checkpointed file still exists, so its offset must be validated.</param>
        private static int StartIndex(List<string> files, LedgerPosition? from, out bool resumesInFile)
        {
            resumesInFile = false;
            if (from == null)
            {
                return 0;
            }

            int exact = files.FindIndex(f => string.Equals(f, from.FileName, StringComparison.OrdinalIgnoreCase));
            if (exact >= 0)
            {
                resumesInFile = true;
                return exact;
            }

            // Checkpointed file is gone (retention/purge): continue with the first later file.
            int later = files.FindIndex(f => LedgerFileOrder.Comparer.Compare(f, from.FileName) > 0);
            return later >= 0 ? later : files.Count;
        }

        /// <summary>Hash of the open file's first complete line; null if there is none yet. Leaves the stream position unspecified.</summary>
        private static string? ComputeFingerprint(FileStream fs)
        {
            fs.Seek(0, SeekOrigin.Begin);
            var buffer = new byte[Math.Min(MaxFingerprintLineBytes, (int)Math.Min(fs.Length, int.MaxValue))];
            int read = 0, n;
            while (read < buffer.Length && (n = fs.Read(buffer, read, buffer.Length - read)) > 0)
            {
                read += n;
            }

            int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
            return newline < 0 ? null : Convert.ToHexString(SHA256.HashData(buffer.AsSpan(0, newline))).ToLowerInvariant();
        }

        /// <returns>True if the end of the file was reached (rather than the entry limit).</returns>
        private static async Task<bool> ReadFileAsync(FileStream fs, ScanState state, CancellationToken cancellationToken)
        {
            fs.Seek(state.Consumed, SeekOrigin.Begin);

            var buffer = new byte[ChunkSize];
            while (!state.IsFull)
            {
                int read = await fs.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    return true;
                }

                // Span work lives in a synchronous method: ref-struct locals are not allowed in async methods
                // before C# 13, and the container image builds with the .NET 8 SDK (C# 12).
                ScanChunk(buffer, read, state);
            }

            return false;
        }

        /// <summary>Consumes the complete lines in <paramref name="buffer"/>[0..count) until the entry limit is reached.</summary>
        private static void ScanChunk(byte[] buffer, int count, ScanState state)
        {
            int lineStart = 0;
            for (int i = 0; i < count && !state.IsFull; i++)
            {
                if (buffer[i] != (byte)'\n')
                {
                    continue;
                }

                ReadOnlySpan<byte> line;
                if (state.Pending.WrittenCount > 0)
                {
                    state.Pending.Write(buffer.AsSpan(lineStart, i - lineStart));
                    line = state.Pending.WrittenSpan;
                }
                else
                {
                    line = buffer.AsSpan(lineStart, i - lineStart);
                }

                state.Consumed += line.Length + 1;
                switch (TryParse(line, out var entry))
                {
                    case ParseOutcome.Entry:
                        state.Sink.Add(entry!);
                        state.Added++;
                        break;
                    case ParseOutcome.Invalid:
                        state.Skipped++;
                        break;
                }

                state.Pending.Clear();
                lineStart = i + 1;
            }

            if (!state.IsFull)
            {
                state.Pending.Write(buffer.AsSpan(lineStart, count - lineStart));
            }
        }

        /// <summary>Mutable scan progress for one file (kept in a class so the async reader holds no spans or refs).</summary>
        private sealed class ScanState
        {
            public ScanState(int maxEntries, long startOffset, List<TumLogEntry> sink)
            {
                MaxEntries = maxEntries;
                Consumed = startOffset;
                Sink = sink;
            }

            public int MaxEntries { get; }
            public List<TumLogEntry> Sink { get; }
            public ArrayBufferWriter<byte> Pending { get; } = new();
            public long Consumed { get; set; }
            public int Added { get; set; }
            public int Skipped { get; set; }
            public bool IsFull => Added >= MaxEntries;
            public bool HasPartialLine => Pending.WrittenCount > 0;
        }

        private enum ParseOutcome { Blank, Entry, Invalid }

        private static ParseOutcome TryParse(ReadOnlySpan<byte> line, out TumLogEntry? entry)
        {
            entry = null;
            line = line.TrimEnd((byte)'\r');
            if (line.IsEmpty || line.Trim((byte)' ').IsEmpty)
            {
                return ParseOutcome.Blank;
            }

            try
            {
                entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                return entry == null ? ParseOutcome.Invalid : ParseOutcome.Entry;
            }
            catch (JsonException)
            {
                return ParseOutcome.Invalid;
            }
        }
    }
}
