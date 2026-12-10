// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Thread-safe, bounded, tenant-scoped tracker recording the latest ingestion timestamp of each observed log source.
/// Enforces per-tenant cardinality limits to prevent unbounded memory growth under spoofed source floods.
/// </summary>
public sealed class LogSourceActivityTracker : ILogSourceActivityTracker
{
    private static readonly HashSet<string> GenericApplicationNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "TUM-Application",
        "TUM-OpenSIEM",
        "TUM-OpenSIEM-Core",
        "TUM-OpenSIEM-SelfMonitor"
    };

    private static readonly HashSet<string> NonIdentifiableIps = new(StringComparer.OrdinalIgnoreCase)
    {
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "localhost",
        "internal",
        "unknown"
    };

    private readonly object _lock = new();
    private readonly Dictionary<string, Dictionary<string, DateTimeOffset>> _byTenant = new(StringComparer.Ordinal);
    private readonly int _maxSourcesPerTenant;
    private readonly TimeProvider _timeProvider;

    public LogSourceActivityTracker(
        IOptions<SelfMonitoringOptions>? options = null,
        TimeProvider? timeProvider = null)
    {
        _maxSourcesPerTenant = (options?.Value ?? new SelfMonitoringOptions()).EffectiveMaxObservedSourcesPerTenant;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public void RecordEntry(string tenantId, TumLogEntry entry)
    {
        if (entry == null)
        {
            return;
        }

        // Never treat internal self-monitoring audit entries as external log sources.
        if (!string.IsNullOrEmpty(entry.StandardAction) &&
            entry.StandardAction.StartsWith("SELF_MONITORING", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string? sourceId = ResolveSourceIdentifier(entry);
        if (string.IsNullOrWhiteSpace(sourceId))
        {
            return;
        }

        DateTimeOffset observedAt = entry.TimestampUtc == default ? _timeProvider.GetUtcNow() : entry.TimestampUtc;
        RecordActivity(tenantId, sourceId, observedAt);
    }

    public void RecordActivity(string tenantId, string sourceId, DateTimeOffset timestampUtc)
    {
        if (string.IsNullOrWhiteSpace(sourceId))
        {
            return;
        }

        string normalizedTenant = TenantIds.Normalize(tenantId);
        if (!TenantIds.IsValid(normalizedTenant))
        {
            return;
        }

        string trimmedSource = sourceId.Trim();
        if (trimmedSource.Length > 255)
        {
            trimmedSource = trimmedSource[..255];
        }

        lock (_lock)
        {
            if (!_byTenant.TryGetValue(normalizedTenant, out var sources))
            {
                sources = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
                _byTenant[normalizedTenant] = sources;
            }

            if (sources.TryGetValue(trimmedSource, out var existing))
            {
                if (timestampUtc > existing)
                {
                    sources[trimmedSource] = timestampUtc;
                }
                return;
            }

            if (sources.Count >= _maxSourcesPerTenant)
            {
                string? oldestKey = null;
                DateTimeOffset oldestTs = DateTimeOffset.MaxValue;
                foreach (var kvp in sources)
                {
                    if (kvp.Value < oldestTs)
                    {
                        oldestTs = kvp.Value;
                        oldestKey = kvp.Key;
                    }
                }

                if (oldestKey != null)
                {
                    sources.Remove(oldestKey);
                }
            }

            sources[trimmedSource] = timestampUtc;
        }
    }

    public IReadOnlyList<ObservedLogSourceRecord> GetObservedSources()
    {
        lock (_lock)
        {
            var list = new List<ObservedLogSourceRecord>();
            foreach (var (tenant, sources) in _byTenant)
            {
                foreach (var (sourceId, lastSeen) in sources)
                {
                    list.Add(new ObservedLogSourceRecord(tenant, sourceId, lastSeen));
                }
            }

            return list;
        }
    }

    /// <summary>
    /// Extracts a stable log source identifier from an ingested entry (Hostname attribute -> ApplicationName -> ClientIp).
    /// </summary>
    public static string? ResolveSourceIdentifier(TumLogEntry entry)
    {
        if (entry == null)
        {
            return null;
        }

        string? hostname = TumLogAttributes.Get(entry, TumLogAttributes.Hostname);
        if (!string.IsNullOrWhiteSpace(hostname))
        {
            return hostname.Trim();
        }

        if (!string.IsNullOrWhiteSpace(entry.ApplicationName))
        {
            string app = entry.ApplicationName.Trim();
            if (!GenericApplicationNames.Contains(app))
            {
                return app;
            }
        }

        if (!string.IsNullOrWhiteSpace(entry.ClientIp))
        {
            string ip = entry.ClientIp.Trim();
            if (!NonIdentifiableIps.Contains(ip))
            {
                return ip;
            }
        }

        return null;
    }
}
