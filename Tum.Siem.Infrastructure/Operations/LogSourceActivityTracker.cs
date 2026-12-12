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
    // Configured expected sources: tracked apart from the discovery pool (so a flood can never evict them) and matched by
    // any identifier of an event, not only its canonical one. LastSeen stays null until the source sends something.
    private readonly Dictionary<(string TenantId, string SourceKey), (string SourceId, DateTimeOffset? LastSeen)> _expected = new();
    private readonly int _maxSourcesPerTenant;
    private readonly TimeProvider _timeProvider;

    public LogSourceActivityTracker(
        IOptions<SelfMonitoringOptions>? options = null,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SelfMonitoringOptions();
        _maxSourcesPerTenant = opts.EffectiveMaxObservedSourcesPerTenant;
        _timeProvider = timeProvider ?? TimeProvider.System;

        foreach (var expected in opts.ExpectedLogSources ?? Enumerable.Empty<ExpectedLogSourceOption>())
        {
            string sourceId = (expected?.SourceId ?? string.Empty).Trim();
            string tenant = TenantIds.Normalize(expected?.TenantId);
            if (sourceId.Length > 0 && TenantIds.IsValid(tenant))
            {
                _expected.TryAdd((tenant, ToSourceKey(sourceId)), (sourceId, null));
            }
        }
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

        // Silence is measured on the collector clock: a source with a skewed clock must not look alive (or dead) because of it.
        DateTimeOffset observedAt = _timeProvider.GetUtcNow();

        string? sourceId = ResolveSourceIdentifier(entry);

        if (_expected.Count > 0)
        {
            string normalizedTenant = TenantIds.Normalize(tenantId);
            // A placeholder sender address (the model default 127.0.0.1) says nothing about who sent the event: it counts
            // as evidence only when the event identifies nothing else, so unrelated traffic cannot keep a configured
            // loopback source green.
            bool senderIpIsEvidence = sourceId == null || !NonIdentifiableIps.Contains(entry.ClientIp?.Trim() ?? string.Empty);
            lock (_lock)
            {
                TouchExpectedNoLock(normalizedTenant, TumLogAttributes.Get(entry, TumLogAttributes.Hostname), observedAt);
                TouchExpectedNoLock(normalizedTenant, entry.ApplicationName, observedAt);
                if (senderIpIsEvidence)
                {
                    TouchExpectedNoLock(normalizedTenant, entry.ClientIp, observedAt);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(sourceId))
        {
            RecordActivity(tenantId, sourceId, observedAt);
        }
    }

    private static string ToSourceKey(string sourceId)
    {
        // The full identifier: two configured sources that share a long prefix are still two sources.
        return sourceId.Trim().ToLowerInvariant();
    }

    private bool TouchExpectedNoLock(string tenantId, string? identifier, DateTimeOffset seenAtUtc)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            return false;
        }

        var key = (tenantId, ToSourceKey(identifier));
        if (!_expected.TryGetValue(key, out var expected))
        {
            return false;
        }

        if (expected.LastSeen is not { } previous || seenAtUtc > previous)
        {
            _expected[key] = (expected.SourceId, seenAtUtc);
        }

        return true;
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

        string fullSource = sourceId.Trim();
        // The length cap bounds what discovery stores, not how a configured source is matched.
        string trimmedSource = fullSource.Length > 255 ? fullSource[..255] : fullSource;

        lock (_lock)
        {
            if (TouchExpectedNoLock(normalizedTenant, fullSource, timestampUtc))
            {
                return;
            }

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
            foreach (var ((tenant, _), (sourceId, lastSeen)) in _expected)
            {
                if (lastSeen is { } seen)
                {
                    list.Add(new ObservedLogSourceRecord(tenant, sourceId, seen));
                }
            }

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
