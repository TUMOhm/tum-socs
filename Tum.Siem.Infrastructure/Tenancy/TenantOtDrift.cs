// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>
/// One OT drift detector per tenant: baselines, door state and alerts never mix, so two tenants with the same device id
/// do not train each other's baselines, and a tenant reads and resets only its own devices. The default tenant keeps
/// the platform detector; with tenancy off only that one is used.
/// </summary>
public sealed class TenantOtDrift : IOtDriftMonitor, IOtDriftObserver
{
    private readonly OtDriftDetector _platform;
    private readonly Func<OtDriftDetector> _factory;
    private readonly ITenantContext? _tenants;
    private readonly Action<string, OtDriftDetector>? _restore;
    private readonly ConcurrentDictionary<string, Lazy<OtDriftDetector>> _byTenant = new(StringComparer.Ordinal);

    /// <param name="restore">Loads a tenant's saved baselines into its new detector. It runs before the detector is
    /// handed out, so no read, sample or reset ever sees an unrestored detector (concurrent first callers wait).</param>
    public TenantOtDrift(OtDriftDetector platform, Func<OtDriftDetector> factory, ITenantContext? tenants, Action<string, OtDriftDetector>? restore = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _factory = factory ?? throw new ArgumentNullException(nameof(factory));
        _tenants = tenants;
        _restore = restore;
    }

    public OtDriftDetector For(string tenantId)
    {
        if (tenantId == TenantIds.Default)
        {
            return _platform;
        }

        if (!TenantIds.IsValid(tenantId))
        {
            throw new InvalidOperationException($"Invalid tenant id '{tenantId}'.");
        }

        return _byTenant.GetOrAdd(tenantId, t => new Lazy<OtDriftDetector>(() =>
        {
            var detector = _factory();
            _restore?.Invoke(t, detector);
            return detector;
        })).Value;
    }

    /// <summary>Every detector created so far, the default tenant first (for persistence).</summary>
    public IReadOnlyList<(string Tenant, OtDriftDetector Detector)> All()
        => [(TenantIds.Default, _platform), .. _byTenant.Where(kv => kv.Value.IsValueCreated).Select(kv => (kv.Key, kv.Value.Value))];

    private OtDriftDetector Current => For(_tenants?.TenantId ?? TenantIds.Default);

    public IReadOnlyList<OtDriftAlert> Observe(TumLogEntry e) => Current.Observe(e);

    public IReadOnlyList<OtBaseline> Baselines() => Current.Baselines();

    public IReadOnlyList<OtDriftAlert> RecentAlerts(int limit = 100) => Current.RecentAlerts(limit);

    public int Reset(string deviceId) => Current.Reset(deviceId);
}
