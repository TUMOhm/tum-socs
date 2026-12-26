// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Real-time cross-platform File Integrity Monitor (FIM) combining FileSystemWatcher events,
/// streaming SHA-256 cryptographic hashing, max file size guards, and per-path debouncing.
/// </summary>
public sealed class FileIntegrityMonitor : IDisposable
{
    public sealed record FileBaselineEntry(string Sha256Hex, long SizeBytes, DateTime LastWriteTimeUtc);

    public const int DefaultMaxFilesPerScan = 50_000;
    public const int DefaultMaxDirectoriesPerScan = 10_000;
    public const int DefaultMaxPendingRetryEvents = 4096;

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly IReadOnlyList<string> _configuredPaths;
    private readonly long _maxFileSizeBytes;
    private readonly TimeSpan _debounceWindow;
    private readonly bool _includeSubdirectories;
    private readonly int _maxFilesPerScan;
    private readonly int _maxPendingRetryEvents;
    private readonly CancellationTokenSource _disposeCts = new();

    private readonly ConcurrentDictionary<string, FileBaselineEntry> _baseline = new(PathComparer);
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _pendingDebounces = new(PathComparer);
    private readonly ConcurrentQueue<FimChangeEvent> _eventQueue = new();
    private readonly Queue<AgentEventDto> _pendingRetryEvents = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly object _lifecycleLock = new();
    private readonly object _baselineMutationLock = new();
    private readonly object _retryLock = new();

    private bool _started;
    private bool _disposed;
    private int _nextTargetIndex;
    private Stack<string>? _resumeDirs;
    private HashSet<string>? _resumeVisitedDirs;
    private Queue<string>? _resumeFiles;

    public event Action<FimChangeEvent>? ChangeDetected;

    public FileIntegrityMonitor(
        IEnumerable<string> monitoredPaths,
        long maxFileSizeBytes = 64L * 1024 * 1024,
        int debounceMilliseconds = 250,
        bool includeSubdirectories = true,
        int maxFilesPerScan = DefaultMaxFilesPerScan,
        int maxPendingRetryEvents = DefaultMaxPendingRetryEvents)
    {
        ArgumentNullException.ThrowIfNull(monitoredPaths);
        if (maxFileSizeBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxFileSizeBytes), "Max file size must be positive.");
        }
        if (maxFilesPerScan <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxFilesPerScan), "Max files per scan must be positive.");
        }

        _configuredPaths = monitoredPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.GetFullPath(p.Trim()))
            .Distinct(PathComparer)
            .ToList();

        _maxFileSizeBytes = maxFileSizeBytes;
        _debounceWindow = TimeSpan.FromMilliseconds(Math.Max(0, debounceMilliseconds));
        _includeSubdirectories = includeSubdirectories;
        _maxFilesPerScan = maxFilesPerScan;
        _maxPendingRetryEvents = Math.Max(1, maxPendingRetryEvents);
    }

    public int PendingRetryEventCount
    {
        get
        {
            lock (_retryLock)
            {
                return _pendingRetryEvents.Count;
            }
        }
    }

    public int BaselineFileCount => _baseline.Count;

    public IReadOnlyList<string> ConfiguredPaths => _configuredPaths;

    public IReadOnlyList<AgentFimBaselineItem> GetCurrentBaselineSnapshot(int maxFiles = 2000)
    {
        int cap = Math.Clamp(maxFiles, 1, 10_000);
        return _baseline
            .Select(kvp => new AgentFimBaselineItem
            {
                FilePath = kvp.Key,
                Sha256Hex = kvp.Value.Sha256Hex,
                SizeBytes = kvp.Value.SizeBytes,
                LastWriteTimeUtc = kvp.Value.LastWriteTimeUtc
            })
            .OrderBy(f => f.FilePath, PathComparer)
            .Take(cap)
            .ToList();
    }

    public bool TryGetBaseline(string filePath, out FileBaselineEntry? entry)
    {
        string normalized = Path.GetFullPath(filePath);
        return _baseline.TryGetValue(normalized, out entry);
    }

    /// <summary>
    /// Walks all configured directories and files, computing streaming SHA-256 baseline digests.
    /// </summary>
    public int BuildBaseline(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        var token = linked.Token;

        lock (_baselineMutationLock)
        {
            var nextBaseline = new Dictionary<string, FileBaselineEntry>(PathComparer);
            int remainingBudget = _maxFilesPerScan;

            foreach (string target in _configuredPaths)
            {
                token.ThrowIfCancellationRequested();
                if (remainingBudget <= 0)
                {
                    break;
                }

                if (File.Exists(target))
                {
                    IndexSingleFileInto(target, nextBaseline);
                    remainingBudget--;
                }
                else if (Directory.Exists(target))
                {
                    foreach (string file in EnumerateFilesSafely(target, _includeSubdirectories, remainingBudget, DefaultMaxDirectoriesPerScan, token))
                    {
                        token.ThrowIfCancellationRequested();
                        if (remainingBudget <= 0)
                        {
                            break;
                        }

                        IndexSingleFileInto(file, nextBaseline);
                        remainingBudget--;
                    }
                }
            }

            token.ThrowIfCancellationRequested();

            _baseline.Clear();
            foreach (var kvp in nextBaseline)
            {
                _baseline[kvp.Key] = kvp.Value;
            }

            _nextTargetIndex = 0;
            _resumeDirs = null;
            _resumeVisitedDirs = null;
            _resumeFiles = null;

            return _baseline.Count;
        }
    }

    /// <summary>
    /// Starts OS-native FileSystemWatcher instances for all existing monitored targets.
    /// </summary>
    public void Start()
    {
        ThrowIfDisposed();

        lock (_lifecycleLock)
        {
            if (_started)
            {
                return;
            }

            foreach (string target in _configuredPaths)
            {
                if (Directory.Exists(target))
                {
                    CreateWatcher(target, "*", _includeSubdirectories);
                }
                else
                {
                    string? parentDir = Path.GetDirectoryName(target);
                    string fileName = Path.GetFileName(target);
                    if (!string.IsNullOrWhiteSpace(parentDir) &&
                        Directory.Exists(parentDir) &&
                        !string.IsNullOrWhiteSpace(fileName))
                    {
                        CreateWatcher(parentDir, fileName, includeSubdirs: false);
                    }
                }
            }

            _started = true;
        }
    }

    /// <summary>
    /// Stops all FileSystemWatcher instances and cancels pending debounce timers.
    /// </summary>
    public void Stop()
    {
        lock (_lifecycleLock)
        {
            foreach (FileSystemWatcher watcher in _watchers)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch
                {
                    // Ignore disposal errors during shutdown
                }
            }

            _watchers.Clear();
            _started = false;
        }

        foreach (KeyValuePair<string, CancellationTokenSource> kvp in _pendingDebounces)
        {
            if (_pendingDebounces.TryRemove(kvp.Key, out CancellationTokenSource? cts))
            {
                try
                {
                    cts.Cancel();
                    cts.Dispose();
                }
                catch
                {
                    // Ignore cancellation errors during shutdown
                }
            }
        }
    }

    /// <summary>
    /// Performs a deterministic reconciliation scan against the in-memory SHA-256 baseline,
    /// detecting any files created, modified, or deleted since the baseline was built.
    /// </summary>
    public IReadOnlyList<FimChangeEvent> ScanForChanges(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        var token = linked.Token;

        var detected = new List<FimChangeEvent>();
        var observedPaths = new HashSet<string>(PathComparer);
        int remainingBudget = _maxFilesPerScan;

        lock (_baselineMutationLock)
        {
            if (_configuredPaths.Count > 0)
            {
                int targetsCompleted = 0;
                int dirsVisited = 0;

                while (targetsCompleted < _configuredPaths.Count
                       && remainingBudget > 0
                       && dirsVisited < DefaultMaxDirectoriesPerScan
                       && !token.IsCancellationRequested)
                {
                    string target = _configuredPaths[_nextTargetIndex];

                    if (File.Exists(target))
                    {
                        string full = Path.GetFullPath(target);
                        observedPaths.Add(full);
                        EvaluateFileStateNoLock(full, detected);
                        remainingBudget--;

                        ClearResumeCheckpoint();
                        _nextTargetIndex = (_nextTargetIndex + 1) % _configuredPaths.Count;
                        targetsCompleted++;
                    }
                    else if (Directory.Exists(target))
                    {
                        var pendingDirs = _resumeDirs ?? CreateInitialDirStack(target);
                        var visitedDirs = _resumeVisitedDirs ?? new HashSet<string>(PathComparer);
                        var pendingFiles = _resumeFiles ?? new Queue<string>();

                        bool targetFinished = ScanDirectoryBudgeted(
                            pendingDirs,
                            visitedDirs,
                            pendingFiles,
                            ref remainingBudget,
                            ref dirsVisited,
                            observedPaths,
                            detected,
                            token);

                        if (targetFinished)
                        {
                            ClearResumeCheckpoint();
                            _nextTargetIndex = (_nextTargetIndex + 1) % _configuredPaths.Count;
                            targetsCompleted++;
                        }
                        else
                        {
                            _resumeDirs = pendingDirs;
                            _resumeVisitedDirs = visitedDirs;
                            _resumeFiles = pendingFiles;
                            break;
                        }
                    }
                    else
                    {
                        ClearResumeCheckpoint();
                        _nextTargetIndex = (_nextTargetIndex + 1) % _configuredPaths.Count;
                        targetsCompleted++;
                    }
                }
            }

            foreach (string baselinedPath in _baseline.Keys.ToList())
            {
                if (!observedPaths.Contains(baselinedPath) && !File.Exists(baselinedPath))
                {
                    if (_baseline.TryRemove(baselinedPath, out FileBaselineEntry? removed))
                    {
                        var ev = new FimChangeEvent
                        {
                            ChangeType = FimChangeType.Deleted,
                            FilePath = baselinedPath,
                            OldHash = removed.Sha256Hex,
                            NewHash = null,
                            SizeBytes = null,
                            DetectedAtUtc = DateTimeOffset.UtcNow
                        };
                        detected.Add(ev);
                        PublishEvent(ev);
                    }
                }
            }
        }

        return detected;
    }

    /// <summary>
    /// Restores undelivered FIM events (preserving original <see cref="AgentEventDto.EventId"/> values)
    /// into a bounded FIFO retry queue so they are drained on the next flush without unbounded memory growth.
    /// </summary>
    public void RestoreEvents(IReadOnlyList<AgentEventDto>? events)
    {
        if (events is null || events.Count == 0)
        {
            return;
        }

        lock (_retryLock)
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

    /// <summary>
    /// Drains up to <paramref name="maxCount"/> previously undelivered FIM events from the FIFO retry queue.
    /// </summary>
    public IReadOnlyList<AgentEventDto> DrainRetryEvents(int maxCount = 100)
    {
        int limit = Math.Max(1, maxCount);
        var drained = new List<AgentEventDto>();
        lock (_retryLock)
        {
            while (drained.Count < limit && _pendingRetryEvents.Count > 0)
            {
                drained.Add(_pendingRetryEvents.Dequeue());
            }
        }

        return drained;
    }

    /// <summary>
    /// Drains up to <paramref name="maxCount"/> pending FIM change events from the internal queue.
    /// </summary>
    public IReadOnlyList<FimChangeEvent> DrainEvents(int maxCount = 100)
    {
        int limit = Math.Max(1, maxCount);
        var drained = new List<FimChangeEvent>();
        while (drained.Count < limit && _eventQueue.TryDequeue(out FimChangeEvent? item))
        {
            drained.Add(item);
        }

        return drained;
    }

    /// <summary>
    /// Computes an authentic streaming SHA-256 hex digest for a file, enforcing the configured max file size guard.
    /// Returns null if the file does not exist, exceeds max size, or cannot be read.
    /// </summary>
    public (string Sha256Hex, long SizeBytes, DateTime LastWriteTimeUtc)? ComputeFileDigest(string filePath)
    {
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                if (!File.Exists(filePath))
                {
                    return null;
                }

                var info = new FileInfo(filePath);
                if (!info.Exists || info.Length > _maxFileSizeBytes)
                {
                    return null;
                }

                using var stream = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: 65536,
                    FileOptions.SequentialScan);

                if (stream.Length > _maxFileSizeBytes)
                {
                    return null;
                }

                byte[] hashBytes = SHA256.HashData(stream);
                string hex = Convert.ToHexString(hashBytes).ToLowerInvariant();
                return (hex, stream.Length, info.LastWriteTimeUtc);
            }
            catch (IOException) when (attempt < 3)
            {
                Thread.Sleep(35 * (attempt + 1));
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
        }

        return null;
    }

    private void CreateWatcher(string directory, string filter, bool includeSubdirs)
    {
        var watcher = new FileSystemWatcher(directory, filter)
        {
            IncludeSubdirectories = includeSubdirs,
            NotifyFilter = NotifyFilters.FileName |
                           NotifyFilters.LastWrite |
                           NotifyFilters.Size |
                           NotifyFilters.CreationTime |
                           NotifyFilters.Security,
            InternalBufferSize = 65536
        };

        watcher.Created += (_, e) => ScheduleDebouncedCheck(e.FullPath);
        watcher.Changed += (_, e) => ScheduleDebouncedCheck(e.FullPath);
        watcher.Deleted += (_, e) => ScheduleDebouncedCheck(e.FullPath);
        watcher.Renamed += (_, e) => HandleRenamed(e.OldFullPath, e.FullPath);
        watcher.Error += (_, _) =>
        {
            // If OS buffer overflowed, run an out-of-band reconciliation scan to avoid missed changes.
            CancellationToken disposeToken;
            try
            {
                if (_disposed)
                {
                    return;
                }

                disposeToken = _disposeCts.Token;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            _ = Task.Run(() =>
            {
                if (!_disposed)
                {
                    ScanForChanges(disposeToken);
                }
            }, disposeToken);
        };

        watcher.EnableRaisingEvents = true;
        _watchers.Add(watcher);
    }

    private void ScheduleDebouncedCheck(string rawPath)
    {
        if (_disposed || string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        string fullPath = Path.GetFullPath(rawPath);

        var nextCts = new CancellationTokenSource();
        CancellationTokenSource? previous = _pendingDebounces.AddOrUpdate(
            fullPath,
            nextCts,
            (_, existing) =>
            {
                try
                {
                    existing.Cancel();
                    existing.Dispose();
                }
                catch
                {
                    // Ignore already-disposed token sources
                }
                return nextCts;
            });

        CancellationToken token = nextCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                if (_debounceWindow > TimeSpan.Zero)
                {
                    await Task.Delay(_debounceWindow, token).ConfigureAwait(false);
                }

                if (token.IsCancellationRequested || _disposed)
                {
                    return;
                }

                _pendingDebounces.TryRemove(new KeyValuePair<string, CancellationTokenSource>(fullPath, nextCts));
                ProcessSinglePathEvent(fullPath);
            }
            catch (OperationCanceledException)
            {
                // Coalesced by a newer event within the debounce window
            }
            catch
            {
                // Keep watcher resilient against transient filesystem errors
            }
            finally
            {
                nextCts.Dispose();
            }
        }, CancellationToken.None);
    }

    private void ProcessSinglePathEvent(string fullPath)
    {
        lock (_baselineMutationLock)
        {
            if (Directory.Exists(fullPath))
            {
                return;
            }

            if (!File.Exists(fullPath))
            {
                if (_baseline.TryRemove(fullPath, out FileBaselineEntry? removed))
                {
                    PublishEvent(new FimChangeEvent
                    {
                        ChangeType = FimChangeType.Deleted,
                        FilePath = fullPath,
                        OldHash = removed.Sha256Hex,
                        NewHash = null,
                        SizeBytes = null,
                        DetectedAtUtc = DateTimeOffset.UtcNow
                    });
                }

                return;
            }

            EvaluateFileStateNoLock(fullPath, null);
        }
    }

    private void HandleRenamed(string rawOldPath, string rawNewPath)
    {
        if (_disposed)
        {
            return;
        }

        string oldPath = Path.GetFullPath(rawOldPath);
        string newPath = Path.GetFullPath(rawNewPath);

        // Cancel any pending debounce for the old path so we don't emit a spurious delete after rename.
        if (_pendingDebounces.TryRemove(oldPath, out CancellationTokenSource? oldCts))
        {
            try
            {
                oldCts.Cancel();
                oldCts.Dispose();
            }
            catch
            {
            }
        }

        lock (_baselineMutationLock)
        {
            if (Directory.Exists(newPath))
            {
                return;
            }

            _baseline.TryRemove(oldPath, out FileBaselineEntry? oldEntry);

            var digest = ComputeFileDigest(newPath);
            if (digest.HasValue)
            {
                var newEntry = new FileBaselineEntry(digest.Value.Sha256Hex, digest.Value.SizeBytes, digest.Value.LastWriteTimeUtc);
                _baseline[newPath] = newEntry;

                PublishEvent(new FimChangeEvent
                {
                    ChangeType = FimChangeType.Renamed,
                    OldFilePath = oldPath,
                    FilePath = newPath,
                    OldHash = oldEntry?.Sha256Hex,
                    NewHash = newEntry.Sha256Hex,
                    SizeBytes = newEntry.SizeBytes,
                    DetectedAtUtc = DateTimeOffset.UtcNow
                });
            }
            else if (oldEntry != null)
            {
                PublishEvent(new FimChangeEvent
                {
                    ChangeType = FimChangeType.Renamed,
                    OldFilePath = oldPath,
                    FilePath = newPath,
                    OldHash = oldEntry.Sha256Hex,
                    NewHash = null,
                    SizeBytes = null,
                    DetectedAtUtc = DateTimeOffset.UtcNow
                });
            }
        }
    }

    private void EvaluateFileStateNoLock(string fullPath, List<FimChangeEvent>? collector)
    {
        var digest = ComputeFileDigest(fullPath);
        if (!digest.HasValue)
        {
            return;
        }

        var current = new FileBaselineEntry(digest.Value.Sha256Hex, digest.Value.SizeBytes, digest.Value.LastWriteTimeUtc);

        if (!_baseline.TryGetValue(fullPath, out FileBaselineEntry? previous))
        {
            _baseline[fullPath] = current;
            var createdEvent = new FimChangeEvent
            {
                ChangeType = FimChangeType.Created,
                FilePath = fullPath,
                OldHash = null,
                NewHash = current.Sha256Hex,
                SizeBytes = current.SizeBytes,
                DetectedAtUtc = DateTimeOffset.UtcNow
            };
            collector?.Add(createdEvent);
            PublishEvent(createdEvent);
            return;
        }

        if (!string.Equals(previous.Sha256Hex, current.Sha256Hex, StringComparison.Ordinal))
        {
            _baseline[fullPath] = current;
            var modifiedEvent = new FimChangeEvent
            {
                ChangeType = FimChangeType.Modified,
                FilePath = fullPath,
                OldHash = previous.Sha256Hex,
                NewHash = current.Sha256Hex,
                SizeBytes = current.SizeBytes,
                DetectedAtUtc = DateTimeOffset.UtcNow
            };
            collector?.Add(modifiedEvent);
            PublishEvent(modifiedEvent);
        }
        else if (previous.SizeBytes != current.SizeBytes || previous.LastWriteTimeUtc != current.LastWriteTimeUtc)
        {
            _baseline[fullPath] = current;
        }
    }

    private void IndexSingleFileNoLock(string filePath)
        => IndexSingleFileInto(filePath, _baseline);

    private void IndexSingleFileInto(string filePath, IDictionary<string, FileBaselineEntry> targetBaseline)
    {
        string fullPath = Path.GetFullPath(filePath);
        var digest = ComputeFileDigest(fullPath);
        if (digest.HasValue)
        {
            targetBaseline[fullPath] = new FileBaselineEntry(
                digest.Value.Sha256Hex,
                digest.Value.SizeBytes,
                digest.Value.LastWriteTimeUtc);
        }
    }

    private void ClearResumeCheckpoint()
    {
        _resumeDirs = null;
        _resumeVisitedDirs = null;
        _resumeFiles = null;
    }

    private static Stack<string> CreateInitialDirStack(string rootDirectory)
    {
        var stack = new Stack<string>();
        stack.Push(rootDirectory);
        return stack;
    }

    private bool ScanDirectoryBudgeted(
        Stack<string> pendingDirs,
        HashSet<string> visitedDirs,
        Queue<string> pendingFiles,
        ref int remainingBudget,
        ref int dirsVisited,
        HashSet<string> observedPaths,
        List<FimChangeEvent> detected,
        CancellationToken token)
    {
        while (remainingBudget > 0 && !token.IsCancellationRequested)
        {
            while (pendingFiles.Count > 0 && remainingBudget > 0 && !token.IsCancellationRequested)
            {
                string full = Path.GetFullPath(pendingFiles.Dequeue());
                observedPaths.Add(full);
                EvaluateFileStateNoLock(full, detected);
                remainingBudget--;
            }

            if (remainingBudget <= 0 || token.IsCancellationRequested)
            {
                return pendingFiles.Count == 0 && pendingDirs.Count == 0;
            }

            if (pendingDirs.Count == 0)
            {
                return true;
            }

            if (dirsVisited >= DefaultMaxDirectoriesPerScan)
            {
                return false;
            }

            string current = pendingDirs.Pop();
            string resolvedCurrent = ResolveDirectoryIdentity(current);
            if (!visitedDirs.Add(resolvedCurrent))
            {
                continue;
            }

            dirsVisited++;

            try
            {
                foreach (string file in Directory.EnumerateFiles(current))
                {
                    if (token.IsCancellationRequested)
                    {
                        break;
                    }

                    pendingFiles.Enqueue(file);
                }
            }
            catch
            {
                // Skip inaccessible directories cleanly
            }

            if (_includeSubdirectories)
            {
                try
                {
                    foreach (string subDir in Directory.EnumerateDirectories(current))
                    {
                        if (token.IsCancellationRequested)
                        {
                            break;
                        }

                        if (dirsVisited + pendingDirs.Count >= DefaultMaxDirectoriesPerScan)
                        {
                            break;
                        }

                        if (!IsDirectoryLinkOrReparsePoint(subDir))
                        {
                            pendingDirs.Push(subDir);
                        }
                    }
                }
                catch
                {
                    // Skip inaccessible directories cleanly
                }
            }
        }

        return pendingFiles.Count == 0 && pendingDirs.Count == 0;
    }

    private void PublishEvent(FimChangeEvent changeEvent)
    {
        _eventQueue.Enqueue(changeEvent);
        ChangeDetected?.Invoke(changeEvent);
    }

    private static IEnumerable<string> EnumerateFilesSafely(
        string rootDirectory,
        bool includeSubdirectories,
        int maxFiles = DefaultMaxFilesPerScan,
        int maxDirectories = DefaultMaxDirectoriesPerScan,
        CancellationToken cancellationToken = default)
    {
        var pendingDirs = new Stack<string>();
        var visitedDirs = new HashSet<string>(PathComparer);
        pendingDirs.Push(rootDirectory);
        int dirsVisited = 0;
        int filesYielded = 0;

        while (pendingDirs.Count > 0 && !cancellationToken.IsCancellationRequested && dirsVisited < maxDirectories && filesYielded < maxFiles)
        {
            string current = pendingDirs.Pop();
            string resolvedCurrent = ResolveDirectoryIdentity(current);
            if (!visitedDirs.Add(resolvedCurrent))
            {
                continue;
            }

            dirsVisited++;

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(current);
                using var probe = files.GetEnumerator();
                if (!probe.MoveNext())
                {
                    files = Array.Empty<string>();
                }
                else
                {
                    files = Directory.EnumerateFiles(current);
                }
            }
            catch
            {
                continue;
            }

            foreach (string file in files)
            {
                if (cancellationToken.IsCancellationRequested || filesYielded >= maxFiles)
                {
                    yield break;
                }

                filesYielded++;
                yield return file;
            }

            if (!includeSubdirectories)
            {
                continue;
            }

            try
            {
                foreach (string subDir in Directory.EnumerateDirectories(current))
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        yield break;
                    }

                    if (dirsVisited + pendingDirs.Count >= maxDirectories)
                    {
                        break;
                    }

                    if (IsDirectoryLinkOrReparsePoint(subDir))
                    {
                        continue;
                    }

                    pendingDirs.Push(subDir);
                }
            }
            catch
            {
                // Skip inaccessible directories cleanly
            }
        }
    }

    private static bool IsDirectoryLinkOrReparsePoint(string directoryPath)
    {
        try
        {
            var info = new DirectoryInfo(directoryPath);
            return info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget != null;
        }
        catch
        {
            return true;
        }
    }

    private static string ResolveDirectoryIdentity(string directoryPath)
    {
        try
        {
            return Directory.ResolveLinkTarget(directoryPath, returnFinalTarget: true)?.FullName
                ?? Path.GetFullPath(directoryPath);
        }
        catch
        {
            return Path.GetFullPath(directoryPath);
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _disposeCts.Cancel();
            _disposeCts.Dispose();
        }
        catch
        {
            // Ignore disposal errors
        }
        Stop();
    }
}
