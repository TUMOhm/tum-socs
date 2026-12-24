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

        public TailFileState(string fullPath)
        {
            FullPath = fullPath;
        }
    }

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly Dictionary<string, TailFileState> _states = new(PathComparer);
    private readonly bool _startAtEndOnFirstSeen;
    private readonly bool _discardOversizedLines;
    private readonly object _lock = new();

    /// <param name="logFilePaths">Files to tail.</param>
    /// <param name="startAtEndOnFirstSeen">Skip what a file already holds when it is first seen.</param>
    /// <param name="discardOversizedLines">Drop a line over 64 KiB whole (counted once) instead of returning it in fragments.</param>
    public LogFileTailer(IEnumerable<string> logFilePaths, bool startAtEndOnFirstSeen = false, bool discardOversizedLines = false)
    {
        ArgumentNullException.ThrowIfNull(logFilePaths);
        _startAtEndOnFirstSeen = startAtEndOnFirstSeen;
        _discardOversizedLines = discardOversizedLines;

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
                byte[]? currentPrefixHash = ComputePrefixHash(stream, state.PrefixLength);
                if (currentPrefixHash == null || !currentPrefixHash.AsSpan().SequenceEqual(state.PrefixSha256))
                {
                    rotated = true;
                }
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
            ReadLinesExactOffset(stream, state, remainingBudget, results);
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

        byte[]? hash = ComputePrefixHash(stream, prefixLen);
        if (hash != null)
        {
            state.PrefixLength = prefixLen;
            state.PrefixSha256 = hash;
        }
    }

    private static byte[]? ComputePrefixHash(FileStream stream, int length)
    {
        if (stream.Length < length || length <= 0)
        {
            return null;
        }

        long savedPos = stream.Position;
        try
        {
            stream.Seek(0, SeekOrigin.Begin);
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
