// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Keeps OT drift baselines across restarts, so a device does not relearn for 30 samples after every deploy: the
/// control-plane store (setting <see cref="SettingKey"/>) when PostgreSQL is configured, else a JSON file next to the
/// ledger. Loaded at start, saved every minute and on stop.
/// </summary>
public sealed class OtBaselinePersistence : BackgroundService
{
    public const string SettingKey = "ot.drift.baselines";

    private readonly Func<IReadOnlyList<(string Tenant, OtDriftDetector Detector)>> _detectors;
    private readonly Func<string, IControlPlaneStore?> _storeFor;
    private readonly Func<string, string> _fileFor;
    private readonly ILogger<OtBaselinePersistence> _logger;
    private readonly HashSet<string> _restored = new(StringComparer.Ordinal);

    /// <summary>Whether the default tenant's saved baselines were read; nothing is saved before that (it would overwrite them).</summary>
    public bool Restored { get { lock (_restored) { return _restored.Contains(TenantIds.Default); } } }

    public OtBaselinePersistence(OtDriftDetector detector, IControlPlaneStore? store, string fallbackFile, ILogger<OtBaselinePersistence> logger)
        : this(() => [(TenantIds.Default, detector)], _ => store, _ => fallbackFile, logger)
    {
    }

    /// <summary>One store (or file) per tenant detector: <paramref name="storeFor"/> and <paramref name="fileFor"/> name each tenant's.</summary>
    public OtBaselinePersistence(Func<IReadOnlyList<(string Tenant, OtDriftDetector Detector)>> detectors,
        Func<string, IControlPlaneStore?> storeFor, Func<string, string> fileFor, ILogger<OtBaselinePersistence> logger)
    {
        _detectors = detectors;
        _storeFor = storeFor;
        _fileFor = fileFor;
        _logger = logger;
    }

    /// <summary>Reads each tenant's saved baselines once (a tenant seen for the first time is read on the next call).</summary>
    public void LoadNow()
    {
        foreach (var (tenant, detector) in _detectors())
        {
            Restore(tenant, detector);
        }
    }

    /// <summary>
    /// Reads one tenant's saved baselines into its detector, once. Called when a tenant's detector is created (before
    /// it is used) and on every tick for any tenant whose earlier read failed.
    /// </summary>
    public void Restore(string tenant, OtDriftDetector detector)
    {
        lock (_restored)
        {
            if (_restored.Contains(tenant))
            {
                return;
            }
        }

        try
        {
            var store = _storeFor(tenant);
            string file = _fileFor(tenant);
            string? json = store != null ? store.LoadSettingJson(SettingKey)?.SettingValueJson : File.Exists(file) ? File.ReadAllText(file) : null;
            if (!string.IsNullOrWhiteSpace(json) && AotJson.Deserialize<List<OtBaseline>>(json) is { } baselines)
            {
                detector.Load(baselines);   // merged with anything learned meanwhile
            }

            lock (_restored)
            {
                _restored.Add(tenant);   // read succeeded (an empty store counts)
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)   // incl. ControlPlanePersistenceException: never stops the host
        {
            _logger.LogWarning(ex, "OT drift baselines of tenant {Tenant} could not be loaded; devices relearn", tenant);
        }
    }

    public void SaveNow()
    {
        foreach (var (tenant, detector) in _detectors())
        {
            lock (_restored)
            {
                if (!_restored.Contains(tenant))
                {
                    continue;   // the stored baselines were never read: saving now would replace them with partial state
                }
            }

            try
            {
                string json = AotJson.Serialize(detector.Baselines().ToList());
                if (_storeFor(tenant) is { } store)
                {
                    store.UpsertSettingJson(SettingKey, json, "ot-drift", DateTimeOffset.UtcNow);
                }
                else
                {
                    string file = _fileFor(tenant);
                    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(file))!);
                    File.WriteAllText(file + ".tmp", json);
                    File.Move(file + ".tmp", file, overwrite: true);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)   // a store outage is logged and retried next tick
            {
                _logger.LogWarning(ex, "OT drift baselines of tenant {Tenant} could not be saved", tenant);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LoadNow();
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                LoadNow();   // retries a failed start-up restore; a no-op once restored
                SaveNow();
            }
        }
        catch (OperationCanceledException)
        {
        }

        SaveNow();
    }
}
