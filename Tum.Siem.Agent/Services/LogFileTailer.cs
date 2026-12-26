// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Cross-platform log file tailer tracking exact per-file UTF-8 byte offsets with automatic
/// detection of truncation and log rotation (both copytruncate and rename-and-recreate).
/// </summary>
public sealed class LogFileTailer
{
    public const int DefaultMaxPendingRetryEvents = 4096;
    private const int FingerprintWindowBytes = 256;
    private const int MaxSingleLineBytes = 64 * 1024;

    /// <summary>Discarded lines do not count towards maxLines, so a discarding poll is bounded by bytes read as well.</summary>
    private const int MaxBytesPerDiscardingPoll = 4 * 1024 * 1024;

    private sealed class TailFileState
    {
        public string FullPath { get; }
        public long ByteOffset { get; set; }
        public int PrefixLength { get; set; }
        public byte[]? PrefixSha256 { get; set; }
        public bool Initialized { get; set; }

        /// <summary>Inside an oversized line whose remaining bytes are skipped up to the next LF, across polls.</summary>
        public bool Discarding { get; set; }

        /// <summary>
        /// Hash of the bytes just before <see cref="ByteOffset"/> when a poll ended while discarding. It tells a replaced
        /// file from the old one when both start the same; null means there is nothing to compare.
        /// </summary>
        public byte[]? DiscardTailSha256 { get; set; }

        public TailFileState(string fullPath)
        {
            FullPath = fullPath;
        }
    }

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly Dictionary<string, TailFileState> _states = new(PathComparer);
    private readonly Queue<AgentEventDto> _pendingRetryEvents = new();
    private readonly bool _startAtEndOnFirstSeen;
    private readonly bool _discardOversizedLines;
    private readonly int _maxPendingRetryEvents;
    private readonly object _lock = new();

    /// <param name="logFilePaths">Files to tail.</param>
    /// <param name="startAtEndOnFirstSeen">Skip what a file already holds when it is first seen.</param>
    /// <param name="discardOversizedLines">Drop a line over 64 KiB whole (counted once) instead of returning it in fragments.</param>
    /// <param name="maxPendingRetryEvents">Maximum number of undelivered events retained for retry (FIFO).</param>
    public LogFileTailer(
        IEnumerable<string> logFilePaths,
        bool startAtEndOnFirstSeen = false,
        bool discardOversizedLines = false,
        int maxPendingRetryEvents = DefaultMaxPendingRetryEvents)
    {
        ArgumentNullException.ThrowIfNull(logFilePaths);
        _startAtEndOnFirstSeen = startAtEndOnFirstSeen;
        _discardOversizedLines = discardOversizedLines;
        _maxPendingRetryEvents = Math.Max(1, maxPendingRetryEvents);

        foreach (string rawPath in logFilePaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            string fullPath = Path.GetFullPath(rawPath.Trim());
            if (!_states.ContainsKey(fullPath))
            {
                _states[fullPath] = new TailFileState(fullPath);
            }
        }
    }

    /// <summary>Number of undelivered tailed log events queued for retry.</summary>
    public int PendingRetryEventCount
    {
        get
        {
            lock (_lock)
            {
                return _pendingRetryEvents.Count;
            }
        }
    }

    /// <summary>
    /// Restores undelivered tailed log events (preserving original <see cref="AgentEventDto.EventId"/> values)
    /// into a bounded FIFO retry queue so they are drained on the next flush without unbounded memory growth.
    /// </summary>
    public void RestoreEvents(IReadOnlyList<AgentEventDto>? events)
    {
        if (events is null || events.Count == 0)
        {
            return;
        }

        lock (_lock)
        {
            foreach (AgentEventDto ev in events)
            {
                _pendingRetryEvents.Enqueue(ev);
                while (_pendingRetryEvents.Count > _maxPendingRetryEvents)
                {
                    _pendingRetryEvents.Dequeue();
                }
            }
        }
    }

    /// <summary>Drains up to <paramref name="maxCount"/> previously undelivered events from the FIFO retry queue.</summary>
    public IReadOnlyList<AgentEventDto> DrainRetryEvents(int maxCount = 200)
    {
        int limit = Math.Max(1, maxCount);
        var drained = new List<AgentEventDto>();
        lock (_lock)
        {
            while (drained.Count < limit && _pendingRetryEvents.Count > 0)
            {
                drained.Add(_pendingRetryEvents.Dequeue());
            }
        }

        return drained;
    }

    /// <summary>Lines dropped whole for being over 64 KiB; stays 0 unless oversized lines are discarded.</summary>
    public long OversizedLinesDiscarded { get; private set; }

    /// <summary>
    /// Returns the currently tracked byte offset for a configured log file.
    /// </summary>
    public long GetTrackedOffset(string filePath)
    {
        string fullPath = Path.GetFullPath(filePath);
        lock (_lock)
        {
            return _states.TryGetValue(fullPath, out TailFileState? state) ? state.ByteOffset : 0;
        }
    }

    /// <summary>
    /// Polls all configured log files and returns up to <paramref name="maxLines"/> newly appended lines.
    /// Automatically resets offsets to 0 when a file is truncated or rotated.
    /// </summary>
    public IReadOnlyList<TailedLogLine> PollNewLines(int maxLines = 200)
    {
        int limit = Math.Max(1, maxLines);
        var results = new List<TailedLogLine>();

        lock (_lock)
        {
            foreach (TailFileState state in _states.Values)
            {
                if (results.Count >= limit)
                {
                    break;
                }

                PollSingleFileNoLock(state, limit - results.Count, results);
            }
        }

        return results;
    }

    private void PollSingleFileNoLock(TailFileState state, int remainingBudget, List<TailedLogLine> results)
    {
        if (!File.Exists(state.FullPath))
        {
            // File disappeared (e.g., mid-rotation); reset offset so newly created file is read from byte 0.
            state.ByteOffset = 0;
            state.PrefixLength = 0;
            state.PrefixSha256 = null;
            state.Discarding = false;
            state.Initialized = true;
            return;
        }

        try
        {
            using var stream = new FileStream(
                state.FullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            long currentLength = stream.Length;

            if (!state.Initialized)
            {
                state.Initialized = true;
                if (_startAtEndOnFirstSeen && currentLength > 0)
                {
                    state.ByteOffset = currentLength;
                    CapturePrefixFingerprint(stream, state);
                    return;
                }
            }

            // Detect truncation (copytruncate or shorter rotated file)
            bool rotated = currentLength < state.ByteOffset;

            // Detect replacement/rotation where the new file is already >= previous byte offset
            if (!rotated && state.ByteOffset > 0 && state.PrefixSha256 != null && state.PrefixLength > 0)
            {
                byte[]? currentPrefixHash = ComputeHash(stream, 0, state.PrefixLength);
                if (currentPrefixHash == null || !currentPrefixHash.AsSpan().SequenceEqual(state.PrefixSha256))
                {
                    rotated = true;
                }
            }

            // A replaced file with the same prefix must not have its first line skipped as the rest of the old one.
            if (!rotated && state.Discarding && state.DiscardTailSha256 != null)
            {
                byte[]? tailHash = ComputeHash(stream, state.ByteOffset - FingerprintWindowBytes, FingerprintWindowBytes);
                rotated = tailHash == null || !tailHash.AsSpan().SequenceEqual(state.DiscardTailSha256);
            }

            if (rotated)
            {
                state.ByteOffset = 0;
                state.PrefixLength = 0;
                state.PrefixSha256 = null;
                state.Discarding = false;
            }

            if (currentLength <= state.ByteOffset)
            {
                return;
            }

            // Capture/refresh prefix fingerprint if needed
            if (state.PrefixSha256 == null || state.PrefixLength < Math.Min(FingerprintWindowBytes, currentLength))
            {
                CapturePrefixFingerprint(stream, state);
            }

            stream.Seek(state.ByteOffset, SeekOrigin.Begin);
            state.DiscardTailSha256 = null;   // stale as soon as the offset moves, also when the read throws
            ReadLinesExactOffset(stream, state, remainingBudget, results);
            if (state.Discarding)
            {
                state.DiscardTailSha256 = ComputeHash(stream, state.ByteOffset - FingerprintWindowBytes, FingerprintWindowBytes);
            }
        }
        catch (IOException)
        {
            // Transient lock during rotation; retry on next poll without losing tracked state.
        }
        catch (UnauthorizedAccessException)
        {
            // Unreadable file; fail safely without throwing.
        }
    }

    private void ReadLinesExactOffset(
        FileStream stream,
        TailFileState state,
        int maxLines,
        List<TailedLogLine> results)
    {
        var lineBuffer = new List<byte>(256);
        byte[] chunk = new byte[4096];
        long lineStartOffset = state.ByteOffset;
        long readLimit = _discardOversizedLines ? stream.Position + MaxBytesPerDiscardingPoll : long.MaxValue;

        // Stopping early is safe: ByteOffset is at a line start, or inside a line that is still being discarded.
        while (results.Count < maxLines && stream.Position < readLimit)
        {
            long chunkStartPos = stream.Position;
            int bytesRead = stream.Read(chunk, 0, chunk.Length);
            if (bytesRead == 0)
            {
                break;
            }

            for (int i = 0; i < bytesRead; i++)
            {
                byte b = chunk[i];
                if (state.Discarding)
                {
                    lineStartOffset = chunkStartPos + i + 1;
                    state.ByteOffset = lineStartOffset;
                    state.Discarding = b != (byte)'\n';
                    continue;
                }

                if (b == (byte)'\n')
                {
                    int payloadCount = lineBuffer.Count;
                    if (payloadCount > 0 && lineBuffer[payloadCount - 1] == (byte)'\r')
                    {
                        payloadCount--;
                    }

                    string text = payloadCount > 0
                        ? Encoding.UTF8.GetString(lineBuffer.ToArray(), 0, payloadCount)
                        : string.Empty;

                    long nextOffset = chunkStartPos + i + 1;
                    state.ByteOffset = nextOffset;
                    lineBuffer.Clear();

                    if (!string.IsNullOrEmpty(text))
                    {
                        results.Add(new TailedLogLine
                        {
                            FilePath = state.FullPath,
                            Line = text,
                            ByteOffset = lineStartOffset,
                            CapturedAtUtc = DateTimeOffset.UtcNow
                        });
                    }

                    lineStartOffset = nextOffset;

                    if (results.Count >= maxLines)
                    {
                        return;
                    }
                }
                else
                {
                    lineBuffer.Add(b);
                    if (_discardOversizedLines)
                    {
                        // A line of exactly the limit may still end in CR LF, so one extra byte is allowed when it is CR.
                        if (lineBuffer.Count > MaxSingleLineBytes + (b == (byte)'\r' ? 1 : 0))
                        {
                            lineBuffer.Clear();
                            lineStartOffset = chunkStartPos + i + 1;
                            state.ByteOffset = lineStartOffset;
                            state.Discarding = true;
                            OversizedLinesDiscarded++;
                        }
                    }
                    else if (lineBuffer.Count >= MaxSingleLineBytes)
                    {
                        string text = Encoding.UTF8.GetString(lineBuffer.ToArray());
                        long nextOffset = chunkStartPos + i + 1;
                        state.ByteOffset = nextOffset;
                        lineBuffer.Clear();

                        results.Add(new TailedLogLine
                        {
                            FilePath = state.FullPath,
                            Line = text,
                            ByteOffset = lineStartOffset,
                            CapturedAtUtc = DateTimeOffset.UtcNow
                        });

                        lineStartOffset = nextOffset;

                        if (results.Count >= maxLines)
                        {
                            return;
                        }
                    }
                }
            }
        }
    }

    private static void CapturePrefixFingerprint(FileStream stream, TailFileState state)
    {
        int prefixLen = (int)Math.Min(FingerprintWindowBytes, stream.Length);
        if (prefixLen <= 0)
        {
            state.PrefixLength = 0;
            state.PrefixSha256 = null;
            return;
        }

        byte[]? hash = ComputeHash(stream, 0, prefixLen);
        if (hash != null)
        {
            state.PrefixLength = prefixLen;
            state.PrefixSha256 = hash;
        }
    }

    private static byte[]? ComputeHash(FileStream stream, long start, int length)
    {
        if (start < 0 || length <= 0 || stream.Length < start + length)
        {
            return null;
        }

        long savedPos = stream.Position;
        try
        {
            stream.Seek(start, SeekOrigin.Begin);
            byte[] buffer = new byte[length];
            int totalRead = 0;
            while (totalRead < length)
            {
                int read = stream.Read(buffer, totalRead, length - totalRead);
                if (read == 0)
                {
                    return null;
                }

                totalRead += read;
            }

            return SHA256.HashData(buffer);
        }
        finally
        {
            stream.Seek(savedPos, SeekOrigin.Begin);
        }
    }
}
