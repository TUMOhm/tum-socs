// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Watches the configured declarative decoder packs directory and triggers debounced atomic snapshot reloads
/// when YAML or JSON pack files are added, modified, renamed, or removed.
/// </summary>
public sealed class DecoderPackWatcherHostedService : IHostedService, IDisposable
{
    private readonly DecoderPackStore _store;
    private readonly DecoderPacksOptions _options;
    private readonly ILogger<DecoderPackWatcherHostedService> _logger;
    private FileSystemWatcher? _watcher;
    private Timer? _debounceTimer;
    private int _disposed;

    public DecoderPackWatcherHostedService(
        DecoderPackStore store,
        IOptions<DecoderPacksOptions> options,
        ILogger<DecoderPackWatcherHostedService> logger)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options?.Value ?? new DecoderPacksOptions();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (!_options.EnableHotReload)
        {
            return Task.CompletedTask;
        }

        string? resolvedDir = _store.ResolvedDirectory;
        if (string.IsNullOrWhiteSpace(resolvedDir) || !Directory.Exists(resolvedDir))
        {
            return Task.CompletedTask;
        }

        try
        {
            _debounceTimer = new Timer(OnDebounceElapsed, null, Timeout.Infinite, Timeout.Infinite);
            _watcher = new FileSystemWatcher(resolvedDir)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime
            };

            _watcher.Changed += OnFileEvent;
            _watcher.Created += OnFileEvent;
            _watcher.Deleted += OnFileEvent;
            _watcher.Renamed += OnRenamedEvent;
            _watcher.Error += OnWatcherError;
            _watcher.EnableRaisingEvents = true;

            _logger.LogInformation("Decoder pack hot-reload watcher started for directory '{Directory}'.", resolvedDir);

            // Changes made between the initial load and enabling events raised no event; reconcile them now.
            OnDebounceElapsed(null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            _logger.LogWarning(ex, "Unable to start decoder pack hot-reload watcher for '{Directory}'. Manual reload remains available.", resolvedDir);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        StopWatcher();
        return Task.CompletedTask;
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e)
    {
        if (ShouldTriggerReload(e.ChangeType, e.FullPath))
        {
            ScheduleReload();
        }
    }

    private void OnRenamedEvent(object sender, RenamedEventArgs e)
    {
        if (ShouldTriggerReload(e.ChangeType, e.FullPath, e.OldFullPath))
        {
            ScheduleReload();
        }
    }

    internal static bool ShouldTriggerReload(WatcherChangeTypes changeType, string? fullPath, string? oldFullPath = null)
    {
        if (IsPackExtension(fullPath) || IsPackExtension(oldFullPath))
        {
            return true;
        }

        // Structural directory changes (moves, renames, removals) do not emit per-file events on Linux.
        // Schedule reconciliation when a directory is created/renamed or when a removed path no longer exists.
        if (changeType == WatcherChangeTypes.Deleted)
        {
            return !string.IsNullOrWhiteSpace(fullPath);
        }

        if (changeType == WatcherChangeTypes.Created)
        {
            return !string.IsNullOrWhiteSpace(fullPath) && Directory.Exists(fullPath);
        }

        if (changeType == WatcherChangeTypes.Renamed)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
            {
                return !string.IsNullOrWhiteSpace(oldFullPath);
            }

            // Confirmed non-pack file renamed to another non-pack file stays filtered; directories or vanished paths reload.
            return Directory.Exists(fullPath) || !File.Exists(fullPath);
        }

        return false;
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        _logger.LogWarning(e.GetException(), "Decoder pack FileSystemWatcher reported an error; scheduling full atomic reload.");
        ScheduleReload();
    }

    private void ScheduleReload()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            _debounceTimer?.Change(_options.EffectiveDebounceMs, Timeout.Infinite);
        }
        catch (ObjectDisposedException)
        {
            // Host is shutting down.
        }
    }

    private void OnDebounceElapsed(object? state)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            var snap = _store.Reload();
            _logger.LogInformation(
                "Hot-reloaded decoder packs (generation={Generation}, loaded={LoadedCount}, errors={ErrorCount}, status={Status}).",
                snap.Generation,
                snap.Packs.Count,
                snap.Errors.Count,
                snap.DirectoryStatus);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected failure while hot-reloading decoder packs; previous atomic snapshot remains active.");
        }
    }

    private static bool IsPackExtension(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string ext = Path.GetExtension(path);
        return ext.Equals(".yml", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".json", StringComparison.OrdinalIgnoreCase);
    }

    private void StopWatcher()
    {
        if (_watcher is not null)
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.Changed -= OnFileEvent;
            _watcher.Created -= OnFileEvent;
            _watcher.Deleted -= OnFileEvent;
            _watcher.Renamed -= OnRenamedEvent;
            _watcher.Error -= OnWatcherError;
            _watcher.Dispose();
            _watcher = null;
        }

        _debounceTimer?.Dispose();
        _debounceTimer = null;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            StopWatcher();
        }
    }
}
