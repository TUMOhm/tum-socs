// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Continuous SIEM self-monitoring evaluator: monitors OS UDP kernel drops, ingestion queue/ring-buffer saturation,
/// WORM and ClickHouse disk watermarks, silent registered agents, and silent expected/observed log sources.
/// Enforces per-condition deduplication (one open incident/alert per condition), automatic resolution when cleared,
/// and cooldown suppression before re-raising.
/// </summary>
public sealed class SelfMonitoringService : ISelfMonitoringService
{
    private const string SelfMonitorActor = "self-monitor";
    private const string AutoResolutionReasonCode = "remediated";
    private const string SelfMonitorAppName = "TUM-OpenSIEM-SelfMonitor";

    private sealed class ConditionState
    {
        public bool IsOpen { get; set; }
        public string? OpenIncidentId { get; set; }
        public DateTimeOffset? FirstTriggeredAtUtc { get; set; }
        public DateTimeOffset? LastResolvedAtUtc { get; set; }
        public string TenantId { get; set; } = TenantIds.Default;

        /// <summary>The incident store was read for a case this condition left open before a restart.</summary>
        public bool Hydrated { get; set; }

        /// <summary>The condition is open but its incident could not be created yet.</summary>
        public bool IncidentPending { get; set; }

        /// <summary>The condition cleared but its incident could not be resolved yet.</summary>
        public bool ResolutionPending { get; set; }

        public string ResolutionDetail { get; set; } = string.Empty;
    }

    private readonly SelfMonitoringOptions _options;
    private readonly IUdpKernelDropProbe _udpProbe;
    private readonly IIngestionQueueProbe _queueProbe;
    private readonly IStorageDiskProbe _diskProbe;
    private readonly IAgentFleetService _agentFleet;
    private readonly ILogSourceActivityTracker _sourceTracker;
    private readonly IIncidentManagementService _incidents;
    private readonly IAlertDispatcher? _alertDispatcher;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SelfMonitoringService> _logger;
    private readonly DateTimeOffset _startedAtUtc;

    private readonly SemaphoreSlim _evalGate = new(1, 1);
    private readonly object _snapshotLock = new();

    private readonly Dictionary<string, ConditionState> _conditionStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _prevQueueDrops = new(StringComparer.OrdinalIgnoreCase);
    // Open self-monitoring incidents per tenant, read at most once per pass (null: the store could not be read).
    private readonly Dictionary<string, IReadOnlyList<SecurityIncidentDto>?> _openIncidents = new(StringComparer.Ordinal);
    private bool _hasUdpBaseline;
    private long _prevUdpInErrors;
    private long _prevUdpRcvbufErrors;

    private DateTimeOffset? _lastEvaluatedAtUtc;
    private IReadOnlyList<SelfMonitoringConditionDto> _latestConditions = Array.Empty<SelfMonitoringConditionDto>();
    private IReadOnlyList<SilentAssetDto> _latestSilentAssets = Array.Empty<SilentAssetDto>();

    public SelfMonitoringService(
        IOptions<SelfMonitoringOptions> options,
        IUdpKernelDropProbe udpProbe,
        IIngestionQueueProbe queueProbe,
        IStorageDiskProbe diskProbe,
        IAgentFleetService agentFleet,
        ILogSourceActivityTracker sourceTracker,
        IIncidentManagementService incidents,
        IAlertDispatcher? alertDispatcher = null,
        TimeProvider? timeProvider = null,
        ILogger<SelfMonitoringService>? logger = null)
    {
        _options = options?.Value ?? new SelfMonitoringOptions();
        _udpProbe = udpProbe ?? throw new ArgumentNullException(nameof(udpProbe));
        _queueProbe = queueProbe ?? throw new ArgumentNullException(nameof(queueProbe));
        _diskProbe = diskProbe ?? throw new ArgumentNullException(nameof(diskProbe));
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _sourceTracker = sourceTracker ?? throw new ArgumentNullException(nameof(sourceTracker));
        _incidents = incidents ?? throw new ArgumentNullException(nameof(incidents));
        _alertDispatcher = alertDispatcher;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<SelfMonitoringService>.Instance;
        _startedAtUtc = _timeProvider.GetUtcNow();
    }

    public async Task<SelfMonitoringSnapshotDto> EvaluateAsync(CancellationToken cancellationToken = default)
    {
        await _evalGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            _openIncidents.Clear();
            var conditions = new List<SelfMonitoringConditionDto>();
            var silentAssets = new List<SilentAssetDto>();
            var seenConditionKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. OS UDP kernel drops (/proc/net/snmp on Linux; unsupported elsewhere)
            await EvaluateUdpKernelDropsAsync(now, conditions, seenConditionKeys, cancellationToken).ConfigureAwait(false);

            // 2. Ingestion queue & ring-buffer saturation / drops
            await EvaluateIngestionQueuesAsync(now, conditions, seenConditionKeys, cancellationToken).ConfigureAwait(false);

            // 3. WORM & ClickHouse disk usage watermarks
            await EvaluateWormDiskUsageAsync(now, conditions, seenConditionKeys, cancellationToken).ConfigureAwait(false);
            await EvaluateClickHouseDiskUsageAsync(now, conditions, seenConditionKeys, cancellationToken).ConfigureAwait(false);

            // 4. Scheduled rule runner failures / quarantined Sigma rules:
            // Hook point: ISigmaRuleEngine currently evaluates rules inline during ingestion and does not expose
            // scheduled rule runner failure counters or quarantined rule state. When such telemetry is added to
            // ISigmaRuleEngine, query it here and route each condition through ReconcileConditionAsync.

            // 5. Silent registered agents (tenant-scoped)
            await EvaluateSilentAgentsAsync(now, conditions, silentAssets, seenConditionKeys, cancellationToken).ConfigureAwait(false);

            // 6. Silent expected & recently observed log sources (tenant-scoped)
            await EvaluateSilentLogSourcesAsync(now, conditions, silentAssets, seenConditionKeys, cancellationToken).ConfigureAwait(false);

            // 7. Auto-resolve and clean up any previously tracked dynamic conditions whose asset/queue disappeared
            CleanupRemovedConditions(now, seenConditionKeys);

            lock (_snapshotLock)
            {
                _lastEvaluatedAtUtc = now;
                _latestConditions = conditions.AsReadOnly();
                _latestSilentAssets = silentAssets.AsReadOnly();
            }

            return BuildSnapshot(TenantIds.Default, now, conditions, silentAssets);
        }
        finally
        {
            _evalGate.Release();
        }
    }

    public SelfMonitoringSnapshotDto GetSnapshot(string? tenantId = null)
    {
        string normalizedTenant;
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            normalizedTenant = TenantIds.Default;
        }
        else
        {
            normalizedTenant = TenantIds.Normalize(tenantId);
            if (!TenantIds.IsValid(normalizedTenant))
            {
                // Fail closed: never expose platform or default-tenant conditions for an invalid tenant identifier.
                DateTimeOffset? invalidEvaluatedAt;
                lock (_snapshotLock)
                {
                    invalidEvaluatedAt = _lastEvaluatedAtUtc;
                }

                return BuildSnapshot(
                    string.Empty,
                    invalidEvaluatedAt,
                    Array.Empty<SelfMonitoringConditionDto>(),
                    Array.Empty<SilentAssetDto>());
            }
        }

        DateTimeOffset? evaluatedAt;
        IReadOnlyList<SelfMonitoringConditionDto> allConditions;
        IReadOnlyList<SilentAssetDto> allSilentAssets;

        lock (_snapshotLock)
        {
            evaluatedAt = _lastEvaluatedAtUtc;
            allConditions = _latestConditions;
            allSilentAssets = _latestSilentAssets;
        }

        // Strict tenant isolation:
        // - Non-default tenants see ONLY their own tenant-scoped conditions and silent assets.
        // - Default (platform) tenant sees platform-scoped conditions plus default-tenant silent assets.
        var scopedConditions = allConditions
            .Where(c => normalizedTenant == TenantIds.Default
                ? (c.IsPlatformScope || string.Equals(c.TenantId, TenantIds.Default, StringComparison.Ordinal))
                : (!c.IsPlatformScope && string.Equals(c.TenantId, normalizedTenant, StringComparison.Ordinal)))
            .ToList();

        var scopedSilentAssets = allSilentAssets
            .Where(a => string.Equals(a.TenantId, normalizedTenant, StringComparison.Ordinal))
            .ToList();

        return BuildSnapshot(normalizedTenant, evaluatedAt, scopedConditions, scopedSilentAssets);
    }

    private async Task EvaluateUdpKernelDropsAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        const string key = SelfMonitoringTaxonomy.KindUdpKernelDrops;
        seenKeys.Add(key);

        UdpKernelDropReading reading = _udpProbe.ReadCounters();
        if (!reading.Supported)
        {
            // If previously open (unlikely), resolve cleanly; otherwise report honest unsupported state.
            ResolveIfOpen(key, now, reading.UnsupportedReason ?? "UDP kernel drop counters are not supported on this OS.");
            conditions.Add(new SelfMonitoringConditionDto
            {
                ConditionKey = key,
                Kind = SelfMonitoringTaxonomy.KindUdpKernelDrops,
                Category = SelfMonitoringTaxonomy.Category,
                TenantId = TenantIds.Default,
                Status = SelfMonitoringTaxonomy.StatusUnsupported,
                Severity = "Info",
                Title = "UDP Kernel Receive Drops",
                Detail = reading.UnsupportedReason ?? "UDP kernel drop counters are unsupported on this OS.",
                ObservedValue = null,
                ThresholdValue = _options.EffectiveUdpDropDeltaThreshold,
                Unit = "drops",
                LastEvaluatedAtUtc = now,
                IsPlatformScope = true
            });
            return;
        }

        long currentIn = reading.InErrors ?? 0L;
        long currentRcv = reading.RcvbufErrors ?? 0L;
        long totalDelta = 0L;

        if (_hasUdpBaseline)
        {
            long inDelta = currentIn >= _prevUdpInErrors ? currentIn - _prevUdpInErrors : 0L;
            long rcvDelta = currentRcv >= _prevUdpRcvbufErrors ? currentRcv - _prevUdpRcvbufErrors : 0L;
            totalDelta = inDelta + rcvDelta;
        }

        _prevUdpInErrors = currentIn;
        _prevUdpRcvbufErrors = currentRcv;
        _hasUdpBaseline = true;

        int threshold = _options.EffectiveUdpDropDeltaThreshold;
        bool firing = totalDelta >= threshold;
        string detail = firing
            ? $"Linux kernel reported {totalDelta} new UDP drop(s) (InErrors={currentIn}, RcvbufErrors={currentRcv}; threshold >= {threshold}). Raise net.core.rmem_max or scale ingestion workers."
            : $"No new kernel UDP drops in the last interval (InErrors={currentIn}, RcvbufErrors={currentRcv}).";

        var dto = await ReconcileConditionAsync(
            key: key,
            kind: SelfMonitoringTaxonomy.KindUdpKernelDrops,
            tenantId: TenantIds.Default,
            isPlatformScope: true,
            isFiring: firing,
            severity: totalDelta >= threshold * 10 ? "Critical" : "High",
            riskScore: totalDelta >= threshold * 10 ? 90 : 78,
            title: "UDP Kernel Packet Drops Detected",
            detail: detail,
            observedValue: totalDelta,
            thresholdValue: threshold,
            unit: "drops",
            standardAction: "SELF_MONITORING_UDP_DROPS",
            sourceIp: "internal",
            now: now,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        conditions.Add(dto);
    }

    private async Task EvaluateIngestionQueuesAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        var queues = _queueProbe.ReadQueues();
        double saturationThreshold = _options.EffectiveQueueSaturationThresholdPercent;
        int dropDeltaThreshold = _options.EffectiveQueueDropDeltaThreshold;

        foreach (var queue in queues)
        {
            string key = $"{SelfMonitoringTaxonomy.KindIngestionQueueSaturation}:{queue.QueueName}";
            seenKeys.Add(key);

            long prevDrops = _prevQueueDrops.TryGetValue(queue.QueueName, out long existing) ? existing : 0L;
            long dropDelta = queue.TotalDropped >= prevDrops ? queue.TotalDropped - prevDrops : 0L;
            _prevQueueDrops[queue.QueueName] = queue.TotalDropped;

            int capacity = Math.Max(1, queue.Capacity);
            double saturationPct = Math.Round((double)Math.Max(0, queue.Depth) / capacity * 100.0, 1);

            bool saturated = saturationPct >= saturationThreshold;
            bool dropping = dropDelta >= dropDeltaThreshold;
            bool firing = saturated || dropping;

            bool isCritical = dropping || saturationPct >= 95.0;
            string severity = isCritical ? "Critical" : "High";
            double riskScore = isCritical ? 92 : 80;

            string detail = firing
                ? $"Ingestion queue '{queue.QueueName}' at {saturationPct:F1}% ({queue.Depth}/{capacity}) with {dropDelta} new drop(s) (total dropped: {queue.TotalDropped})."
                : $"Ingestion queue '{queue.QueueName}' healthy at {saturationPct:F1}% ({queue.Depth}/{capacity}, total dropped: {queue.TotalDropped}).";

            var dto = await ReconcileConditionAsync(
                key: key,
                kind: SelfMonitoringTaxonomy.KindIngestionQueueSaturation,
                tenantId: TenantIds.Default,
                isPlatformScope: true,
                isFiring: firing,
                severity: severity,
                riskScore: riskScore,
                title: $"Ingestion Queue Saturation ({queue.QueueName})",
                detail: detail,
                observedValue: saturationPct,
                thresholdValue: saturationThreshold,
                unit: "%",
                standardAction: "SELF_MONITORING_QUEUE_SATURATION",
                sourceIp: "internal",
                now: now,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            conditions.Add(dto);
        }
    }

    private async Task EvaluateWormDiskUsageAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        const string key = SelfMonitoringTaxonomy.KindWormDiskUsage;
        seenKeys.Add(key);

        DiskUsageReading reading = await _diskProbe.ReadWormDiskUsageAsync(cancellationToken).ConfigureAwait(false);
        double threshold = _options.EffectiveDiskCriticalThresholdPercent;

        if (!reading.Supported || !reading.UsedPercent.HasValue)
        {
            string reason = reading.ErrorOrReason ?? "Unable to measure WORM storage disk usage.";
            // A failed measurement is no evidence that usage fell: an open incident stays open.
            conditions.Add(new SelfMonitoringConditionDto
            {
                ConditionKey = key,
                Kind = SelfMonitoringTaxonomy.KindWormDiskUsage,
                Category = SelfMonitoringTaxonomy.Category,
                TenantId = TenantIds.Default,
                Status = reading.Supported ? SelfMonitoringTaxonomy.StatusError : SelfMonitoringTaxonomy.StatusUnsupported,
                Severity = "Medium",
                Title = "WORM Ledger Disk Capacity",
                Detail = reason,
                ObservedValue = null,
                ThresholdValue = threshold,
                Unit = "%",
                LastEvaluatedAtUtc = now,
                IsPlatformScope = true
            });
            return;
        }

        double usedPct = reading.UsedPercent.Value;
        bool firing = usedPct >= threshold;
        string estDaysSuffix = reading.EstimatedDaysRemaining.HasValue
            ? $" (~{reading.EstimatedDaysRemaining.Value:F1} days remaining)"
            : string.Empty;
        string mountLabel = string.IsNullOrWhiteSpace(reading.MountOrDiskName) ? "WORM volume" : reading.MountOrDiskName;

        string detail = firing
            ? $"WORM storage volume '{mountLabel}' usage is {usedPct:F1}% (>= {threshold:F1}%){estDaysSuffix}. WORM files are not silently evicted; expand storage."
            : $"WORM storage volume '{mountLabel}' usage is {usedPct:F1}% (threshold {threshold:F1}%){estDaysSuffix}.";

        var dto = await ReconcileConditionAsync(
            key: key,
            kind: SelfMonitoringTaxonomy.KindWormDiskUsage,
            tenantId: TenantIds.Default,
            isPlatformScope: true,
            isFiring: firing,
            severity: "Critical",
            riskScore: 95,
            title: "WORM Storage Disk Critical",
            detail: detail,
            observedValue: usedPct,
            thresholdValue: threshold,
            unit: "%",
            standardAction: "SELF_MONITORING_WORM_DISK",
            sourceIp: "internal",
            now: now,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        conditions.Add(dto);
    }

    private async Task EvaluateClickHouseDiskUsageAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        const string key = SelfMonitoringTaxonomy.KindClickHouseDiskUsage;
        seenKeys.Add(key);

        DiskUsageReading reading = await _diskProbe.ReadClickHouseDiskUsageAsync(cancellationToken).ConfigureAwait(false);
        double threshold = _options.EffectiveDiskCriticalThresholdPercent;

        if (!reading.Configured)
        {
            ResolveIfOpen(key, now, "ClickHouse storage is not configured.");
            conditions.Add(new SelfMonitoringConditionDto
            {
                ConditionKey = key,
                Kind = SelfMonitoringTaxonomy.KindClickHouseDiskUsage,
                Category = SelfMonitoringTaxonomy.Category,
                TenantId = TenantIds.Default,
                Status = SelfMonitoringTaxonomy.StatusUnsupported,
                Severity = "Info",
                Title = "ClickHouse Disk Capacity",
                Detail = reading.ErrorOrReason ?? "ClickHouse storage is not configured.",
                ObservedValue = null,
                ThresholdValue = threshold,
                Unit = "%",
                LastEvaluatedAtUtc = now,
                IsPlatformScope = true
            });
            return;
        }

        if (!reading.Supported || !reading.UsedPercent.HasValue)
        {
            string reason = reading.ErrorOrReason ?? "Unable to query ClickHouse disk capacity.";
            conditions.Add(new SelfMonitoringConditionDto
            {
                ConditionKey = key,
                Kind = SelfMonitoringTaxonomy.KindClickHouseDiskUsage,
                Category = SelfMonitoringTaxonomy.Category,
                TenantId = TenantIds.Default,
                Status = reading.Supported ? SelfMonitoringTaxonomy.StatusError : SelfMonitoringTaxonomy.StatusUnsupported,
                Severity = "Medium",
                Title = "ClickHouse Disk Capacity",
                Detail = reason,
                ObservedValue = null,
                ThresholdValue = threshold,
                Unit = "%",
                LastEvaluatedAtUtc = now,
                IsPlatformScope = true
            });
            return;
        }

        double usedPct = reading.UsedPercent.Value;
        bool firing = usedPct >= threshold;
        string diskLabel = string.IsNullOrWhiteSpace(reading.MountOrDiskName) ? "default" : reading.MountOrDiskName;
        string detail = firing
            ? $"ClickHouse disk '{diskLabel}' usage is {usedPct:F1}% (>= {threshold:F1}%). Expand ClickHouse storage or verify TTL retention."
            : $"ClickHouse disk '{diskLabel}' usage is {usedPct:F1}% (threshold {threshold:F1}%).";

        var dto = await ReconcileConditionAsync(
            key: key,
            kind: SelfMonitoringTaxonomy.KindClickHouseDiskUsage,
            tenantId: TenantIds.Default,
            isPlatformScope: true,
            isFiring: firing,
            severity: "Critical",
            riskScore: 92,
            title: "ClickHouse Storage Disk Critical",
            detail: detail,
            observedValue: usedPct,
            thresholdValue: threshold,
            unit: "%",
            standardAction: "SELF_MONITORING_CLICKHOUSE_DISK",
            sourceIp: "internal",
            now: now,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        conditions.Add(dto);
    }

    private async Task EvaluateSilentAgentsAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        List<SilentAssetDto> silentAssets,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<AgentSummaryDto> agents;
        using (TenantScope.Use(TenantIds.Default))
        {
            agents = _agentFleet.GetFleetSummary().Agents;
        }

        int thresholdMinutes = _options.EffectiveSilentAgentThresholdMinutes;
        TimeSpan threshold = TimeSpan.FromMinutes(thresholdMinutes);

        foreach (var agent in agents)
        {
            if (agent.LastHeartbeatUtc is not { } lastHeartbeat)
            {
                // Never reported: pending enrollment, not a silent agent.
                continue;
            }

            string tenantId = TenantIds.Normalize(agent.TenantId);
            if (!TenantIds.IsValid(tenantId))
            {
                tenantId = TenantIds.Default;
            }

            string key = $"{SelfMonitoringTaxonomy.KindSilentAgent}:{tenantId}:{agent.AgentId}";
            seenKeys.Add(key);

            TimeSpan silence = now - lastHeartbeat;
            bool isSilent = silence > threshold;
            double silentMinutes = Math.Round(Math.Max(0.0, silence.TotalMinutes), 1);

            string detail = isSilent
                ? $"Agent '{agent.Hostname}' ({agent.AgentId}) has not reported a heartbeat for {silentMinutes:F1} min (threshold > {thresholdMinutes} min; last seen {lastHeartbeat:u})."
                : $"Agent '{agent.Hostname}' ({agent.AgentId}) heartbeating normally (last seen {silentMinutes:F1} min ago).";

            var dto = await ReconcileConditionAsync(
                key: key,
                kind: SelfMonitoringTaxonomy.KindSilentAgent,
                tenantId: tenantId,
                isPlatformScope: false,
                isFiring: isSilent,
                severity: "High",
                riskScore: 80,
                title: $"Silent Endpoint Agent: {agent.Hostname} ({agent.AgentId})",
                detail: detail,
                observedValue: silentMinutes,
                thresholdValue: thresholdMinutes,
                unit: "minutes",
                standardAction: "SELF_MONITORING_SILENT_AGENT",
                sourceIp: string.IsNullOrWhiteSpace(agent.IpAddress) ? "0.0.0.0" : agent.IpAddress,
                now: now,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (isSilent)
            {
                conditions.Add(dto);
                silentAssets.Add(new SilentAssetDto
                {
                    AssetId = agent.AgentId,
                    AssetType = SelfMonitoringTaxonomy.AssetTypeAgent,
                    DisplayName = agent.Hostname,
                    TenantId = tenantId,
                    LastSeenUtc = lastHeartbeat,
                    SilentMinutes = silentMinutes,
                    ThresholdMinutes = thresholdMinutes,
                    IsExpectedConfigured = true,
                    IncidentId = dto.IncidentId,
                    IpAddress = agent.IpAddress
                });
            }
        }
    }

    private async Task EvaluateSilentLogSourcesAsync(
        DateTimeOffset now,
        List<SelfMonitoringConditionDto> conditions,
        List<SilentAssetDto> silentAssets,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        var observedRecords = _sourceTracker.GetObservedSources();
        var observedLookup = new Dictionary<(string TenantId, string SourceId), DateTimeOffset>();
        foreach (var rec in observedRecords)
        {
            var composite = (rec.TenantId, rec.SourceId.ToLowerInvariant());
            if (!observedLookup.TryGetValue(composite, out var existing) || rec.LastSeenUtc > existing)
            {
                observedLookup[composite] = rec.LastSeenUtc;
            }
        }

        int defaultThresholdMinutes = _options.EffectiveSilentSourceThresholdMinutes;
        int lookbackDays = _options.EffectiveObservedSourceLookbackDays;
        TimeSpan lookbackWindow = TimeSpan.FromDays(lookbackDays);

        var evaluatedSources = new HashSet<(string TenantId, string SourceIdLower)>();

        // 1. Explicitly configured expected log sources
        foreach (var expected in _options.ExpectedLogSources ?? Enumerable.Empty<ExpectedLogSourceOption>())
        {
            string sourceId = (expected?.SourceId ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(sourceId))
            {
                continue;
            }

            string tenantId = TenantIds.Normalize(expected?.TenantId);
            if (!TenantIds.IsValid(tenantId))
            {
                continue;
            }

            var dedupTuple = (tenantId, sourceId.ToLowerInvariant());
            if (!evaluatedSources.Add(dedupTuple))
            {
                continue;
            }

            int thresholdMinutes = expected?.SilenceThresholdMinutes is { } custom
                ? Math.Clamp(custom, SelfMonitoringOptions.MinSilenceThresholdMinutes, SelfMonitoringOptions.MaxSilenceThresholdMinutes)
                : defaultThresholdMinutes;

            bool hasSeen = observedLookup.TryGetValue(dedupTuple, out DateTimeOffset lastSeenUtc);
            DateTimeOffset referenceTime = hasSeen ? lastSeenUtc : _startedAtUtc;
            TimeSpan silence = now - referenceTime;
            double silentMinutes = Math.Round(Math.Max(0.0, silence.TotalMinutes), 1);

            string key = $"{SelfMonitoringTaxonomy.KindSilentLogSource}:{tenantId}:{sourceId.ToLowerInvariant()}";
            seenKeys.Add(key);

            // Never heard from since startup is no evidence of recovery: a case left open before a restart stays firing.
            bool isSilent = silence > TimeSpan.FromMinutes(thresholdMinutes) || (!hasSeen && GetState(key, tenantId).IsOpen);

            string detail = isSilent
                ? (hasSeen
                    ? $"Expected log source '{sourceId}' has been silent for {silentMinutes:F1} min (threshold > {thresholdMinutes} min; last seen {lastSeenUtc:u})."
                    : $"Expected log source '{sourceId}' has not sent any telemetry since monitor start ({silentMinutes:F1} min ago; threshold > {thresholdMinutes} min).")
                : $"Expected log source '{sourceId}' active (last seen {silentMinutes:F1} min ago).";

            var dto = await ReconcileConditionAsync(
                key: key,
                kind: SelfMonitoringTaxonomy.KindSilentLogSource,
                tenantId: tenantId,
                isPlatformScope: false,
                isFiring: isSilent,
                severity: "High",
                riskScore: 78,
                title: $"Silent Log Source: {sourceId}",
                detail: detail,
                observedValue: silentMinutes,
                thresholdValue: thresholdMinutes,
                unit: "minutes",
                standardAction: "SELF_MONITORING_SILENT_SOURCE",
                sourceIp: "internal",
                now: now,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (isSilent)
            {
                conditions.Add(dto);
                silentAssets.Add(new SilentAssetDto
                {
                    AssetId = sourceId,
                    AssetType = SelfMonitoringTaxonomy.AssetTypeLogSource,
                    DisplayName = sourceId,
                    TenantId = tenantId,
                    LastSeenUtc = hasSeen ? lastSeenUtc : null,
                    SilentMinutes = silentMinutes,
                    ThresholdMinutes = thresholdMinutes,
                    IsExpectedConfigured = true,
                    IncidentId = dto.IncidentId
                });
            }
        }

        // 2. Automatically observed log sources active within the last N days
        if (lookbackDays <= 0)
        {
            return;
        }

        foreach (var rec in observedRecords)
        {
            var dedupTuple = (rec.TenantId, rec.SourceId.ToLowerInvariant());
            if (!evaluatedSources.Add(dedupTuple))
            {
                continue;
            }

            TimeSpan silence = now - rec.LastSeenUtc;
            if (silence > lookbackWindow)
            {
                // Aged out beyond lookback window; no longer tracked as active silent source.
                continue;
            }

            bool isSilent = silence > TimeSpan.FromMinutes(defaultThresholdMinutes);
            double silentMinutes = Math.Round(Math.Max(0.0, silence.TotalMinutes), 1);

            string key = $"{SelfMonitoringTaxonomy.KindSilentLogSource}:{rec.TenantId}:{rec.SourceId.ToLowerInvariant()}";
            seenKeys.Add(key);

            string detail = isSilent
                ? $"Observed log source '{rec.SourceId}' has been silent for {silentMinutes:F1} min (threshold > {defaultThresholdMinutes} min; last seen {rec.LastSeenUtc:u})."
                : $"Observed log source '{rec.SourceId}' active (last seen {silentMinutes:F1} min ago).";

            var dto = await ReconcileConditionAsync(
                key: key,
                kind: SelfMonitoringTaxonomy.KindSilentLogSource,
                tenantId: rec.TenantId,
                isPlatformScope: false,
                isFiring: isSilent,
                severity: "Medium",
                riskScore: 65,
                title: $"Silent Log Source: {rec.SourceId}",
                detail: detail,
                observedValue: silentMinutes,
                thresholdValue: defaultThresholdMinutes,
                unit: "minutes",
                standardAction: "SELF_MONITORING_SILENT_SOURCE",
                sourceIp: "internal",
                now: now,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (isSilent)
            {
                conditions.Add(dto);
                silentAssets.Add(new SilentAssetDto
                {
                    AssetId = rec.SourceId,
                    AssetType = SelfMonitoringTaxonomy.AssetTypeLogSource,
                    DisplayName = rec.SourceId,
                    TenantId = rec.TenantId,
                    LastSeenUtc = rec.LastSeenUtc,
                    SilentMinutes = silentMinutes,
                    ThresholdMinutes = defaultThresholdMinutes,
                    IsExpectedConfigured = false,
                    IncidentId = dto.IncidentId
                });
            }
        }
    }

    private async Task<SelfMonitoringConditionDto> ReconcileConditionAsync(
        string key,
        string kind,
        string tenantId,
        bool isPlatformScope,
        bool isFiring,
        string severity,
        double riskScore,
        string title,
        string detail,
        double? observedValue,
        double? thresholdValue,
        string? unit,
        string standardAction,
        string? sourceIp,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var state = GetState(key, tenantId);
        state.TenantId = tenantId;

        TimeSpan cooldown = _options.EffectiveCooldown;
        string effectiveDetail = detail;

        if (isFiring)
        {
            bool newEpisode = false;
            if (!state.IsOpen)
            {
                bool inCooldown = state.LastResolvedAtUtc.HasValue &&
                                  cooldown > TimeSpan.Zero &&
                                  (now - state.LastResolvedAtUtc.Value) < cooldown;

                if (inCooldown)
                {
                    double remainingSec = Math.Ceiling((cooldown - (now - state.LastResolvedAtUtc!.Value)).TotalSeconds);
                    effectiveDetail = $"{detail} (Alert suppressed during cooldown; {remainingSec:F0}s remaining.)";
                }
                else
                {
                    newEpisode = true;
                    state.IsOpen = true;
                    state.FirstTriggeredAtUtc = now;
                    // A case that is still waiting to be resolved is reused rather than duplicated.
                    state.ResolutionPending = false;
                    state.IncidentPending = state.OpenIncidentId == null;
                }
            }

            // Not before the store was read: the case may already exist from before a restart.
            if (state.IncidentPending && state.Hydrated)
            {
                state.OpenIncidentId = RaiseIncidentSafe(tenantId, title, severity, WithMarker(detail, key), sourceIp);
                state.IncidentPending = state.OpenIncidentId == null;
                // A failed create may still have committed, so look for it again before the next attempt.
                state.Hydrated = !state.IncidentPending;
            }

            if (newEpisode)
            {
                await DispatchAlertSafeAsync(tenantId, title, detail, severity, riskScore, standardAction, sourceIp, now, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        else
        {
            Close(state, now, detail);
        }

        return new SelfMonitoringConditionDto
        {
            ConditionKey = key,
            Kind = kind,
            Category = SelfMonitoringTaxonomy.Category,
            TenantId = tenantId,
            Status = isFiring ? SelfMonitoringTaxonomy.StatusFiring : SelfMonitoringTaxonomy.StatusHealthy,
            Severity = isFiring ? severity : "Info",
            Title = title,
            Detail = effectiveDetail,
            ObservedValue = observedValue,
            ThresholdValue = thresholdValue,
            Unit = unit,
            IncidentId = state.IsOpen ? state.OpenIncidentId : null,
            FirstTriggeredAtUtc = state.IsOpen ? state.FirstTriggeredAtUtc : null,
            LastEvaluatedAtUtc = now,
            LastResolvedAtUtc = state.LastResolvedAtUtc,
            IsPlatformScope = isPlatformScope
        };
    }

    private ConditionState GetState(string key, string tenantId)
    {
        if (!_conditionStates.TryGetValue(key, out var state))
        {
            state = new ConditionState { TenantId = tenantId };
            _conditionStates[key] = state;
        }

        if (!state.Hydrated)
        {
            Hydrate(key, state, tenantId);
        }

        return state;
    }

    /// <summary>
    /// Reattaches a condition to the incident it left open in the durable store, so a restart neither raises a duplicate
    /// nor forgets to resolve it.
    /// </summary>
    private void Hydrate(string key, ConditionState state, string tenantId)
    {
        if (!_openIncidents.TryGetValue(tenantId, out var open))
        {
            try
            {
                using (TenantScope.Use(tenantId))
                {
                    open = _incidents.ListIncidents().Items
                        .Where(i => i.CreatedBy == SelfMonitorActor &&
                                    i.Category == SelfMonitoringTaxonomy.Category &&
                                    i.Status != "resolved" && i.Status != "false_positive")
                        .ToList();
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Self-monitoring failed to read open incidents for tenant '{TenantId}'.", LogText.Sanitize(tenantId));
                open = null;
            }

            _openIncidents[tenantId] = open;
        }

        if (open == null)
        {
            return;
        }

        state.Hydrated = true;
        string marker = IncidentMarker(key);
        var match = open.FirstOrDefault(i => i.Description.EndsWith(marker, StringComparison.Ordinal));
        if (match == null || state.OpenIncidentId != null)
        {
            return;
        }

        state.OpenIncidentId = match.IncidentId;
        state.IncidentPending = false;
        if (!state.IsOpen)
        {
            state.IsOpen = true;
            state.FirstTriggeredAtUtc = match.CreatedAtUtc;
        }
    }

    // Hashed, so that a source-supplied identifier inside the key can never imitate another condition's marker.
    private static string IncidentMarker(string key)
        => $"[monitor-condition:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key.ToLowerInvariant())), 0, 16)}]";

    private static string WithMarker(string detail, string key) => $"{detail}\n{IncidentMarker(key)}";

    private void ResolveIfOpen(string key, DateTimeOffset now, string resolutionDetail)
        => Close(GetState(key, TenantIds.Default), now, resolutionDetail);

    /// <summary>Ends the open episode, if any, and resolves its incident; a failed resolution is retried on a later pass.</summary>
    private void Close(ConditionState state, DateTimeOffset now, string resolutionDetail)
    {
        if (state.IsOpen)
        {
            state.IsOpen = false;
            state.IncidentPending = false;
            state.LastResolvedAtUtc = now;
            state.ResolutionPending = state.OpenIncidentId != null;
            state.ResolutionDetail = resolutionDetail;
        }

        if (state.ResolutionPending && ResolveIncidentSafe(state.TenantId, state.OpenIncidentId!, now, state.ResolutionDetail))
        {
            state.ResolutionPending = false;
            state.OpenIncidentId = null;
        }
    }

    private void CleanupRemovedConditions(DateTimeOffset now, HashSet<string> seenKeys)
    {
        var staleKeys = _conditionStates.Keys
            .Where(k => !seenKeys.Contains(k))
            .ToList();

        foreach (string staleKey in staleKeys)
        {
            var state = _conditionStates[staleKey];
            Close(state, now, "Condition cleared: asset or queue no longer present.");

            if (!state.ResolutionPending && (!state.LastResolvedAtUtc.HasValue || (now - state.LastResolvedAtUtc.Value) >= _options.EffectiveCooldown))
            {
                _conditionStates.Remove(staleKey);
            }
        }
    }

    private string? RaiseIncidentSafe(string tenantId, string title, string severity, string description, string? sourceIp)
    {
        try
        {
            using (TenantScope.Use(tenantId))
            {
                var created = _incidents.CreateIncident(new CreateIncidentRequest
                {
                    Title = title,
                    Severity = IncidentTaxonomy.TryNormalizeSeverity(severity, out string normalized) ? normalized : "High",
                    Category = SelfMonitoringTaxonomy.Category,
                    Description = description,
                    SourceIp = sourceIp
                }, SelfMonitorActor);
                return created.IncidentId;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Self-monitoring failed to create incident '{Title}' for tenant '{TenantId}'.",
                LogText.Sanitize(title), LogText.Sanitize(tenantId));
            return null;
        }
    }

    /// <summary>
    /// False when the store rejected the update. A case that no longer exists, or that an analyst already closed,
    /// counts as resolved. The case follows the enforced lifecycle (a new case is moved to investigating first) and
    /// closes with a configured resolution reason code; a pass that stops part-way resumes from the stored status.
    /// </summary>
    private bool ResolveIncidentSafe(string tenantId, string incidentId, DateTimeOffset now, string resolutionDetail)
    {
        try
        {
            using (TenantScope.Use(tenantId))
            {
                var current = _incidents.GetIncident(incidentId);
                if (current == null || IncidentWorkflowRules.IsClosingStatus(current.Status))
                {
                    return true;
                }

                if (!IncidentWorkflowRules.CanTransition(current.Status, "resolved"))
                {
                    if (_incidents.UpdateIncident(incidentId, new UpdateIncidentRequest { Status = "investigating" }, SelfMonitorActor) == null)
                    {
                        return true;
                    }
                }

                _incidents.UpdateIncident(incidentId, new UpdateIncidentRequest
                {
                    Status = "resolved",
                    ResolutionReasonCode = SelectAutoResolutionReasonCode(),
                    AppendNote = $"Auto-resolved by self-monitoring at {now:O}: {resolutionDetail}"
                }, SelfMonitorActor);
            }

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Self-monitoring failed to auto-resolve incident '{IncidentId}' for tenant '{TenantId}'.",
                LogText.Sanitize(incidentId), LogText.Sanitize(tenantId));
            return false;
        }
    }

    /// <summary>The tenant's own reason code for a condition that cleared: <c>remediated</c> when configured, else the first one.</summary>
    private string? SelectAutoResolutionReasonCode()
    {
        var codes = _incidents.GetSlaConfig().ResolutionReasonCodes;
        return codes.FirstOrDefault(c => string.Equals(c, AutoResolutionReasonCode, StringComparison.OrdinalIgnoreCase))
               ?? codes.FirstOrDefault();
    }

    private async Task DispatchAlertSafeAsync(
        string tenantId,
        string title,
        string description,
        string severity,
        double riskScore,
        string standardAction,
        string? sourceIp,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (_alertDispatcher == null)
        {
            return;
        }

        var band = severity switch
        {
            "Critical" => RiskSeverityBand.Critical,
            "High" => RiskSeverityBand.High,
            "Medium" => RiskSeverityBand.Medium,
            _ => RiskSeverityBand.Low
        };

        try
        {
            using (TenantScope.Use(tenantId))
            {
                await _alertDispatcher.DispatchAlertAsync(new AlertNotification
                {
                    Title = $"[{SelfMonitoringTaxonomy.Category}] {title}",
                    Description = description,
                    RiskScore = Math.Clamp(riskScore, 0, 100),
                    SeverityBand = band,
                    TimestampUtc = now,
                    ClientIp = string.IsNullOrWhiteSpace(sourceIp) ? "internal" : sourceIp,
                    ApplicationName = SelfMonitorAppName,
                    StandardAction = standardAction
                }, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Self-monitoring failed to dispatch alert '{Action}' for tenant '{TenantId}'.",
                LogText.Sanitize(standardAction), LogText.Sanitize(tenantId));
        }
    }

    private SelfMonitoringSnapshotDto BuildSnapshot(
        string tenantId,
        DateTimeOffset? evaluatedAtUtc,
        IReadOnlyList<SelfMonitoringConditionDto> conditions,
        IReadOnlyList<SilentAssetDto> silentAssets)
    {
        int activeCount = conditions.Count(c => string.Equals(c.Status, SelfMonitoringTaxonomy.StatusFiring, StringComparison.OrdinalIgnoreCase));
        bool anyCritical = conditions.Any(c =>
            string.Equals(c.Status, SelfMonitoringTaxonomy.StatusFiring, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(c.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
        bool anyWarningOrError = activeCount > 0 ||
            conditions.Any(c => string.Equals(c.Status, SelfMonitoringTaxonomy.StatusError, StringComparison.OrdinalIgnoreCase));

        string overall = anyCritical
            ? SelfMonitoringTaxonomy.OverallCritical
            : (anyWarningOrError ? SelfMonitoringTaxonomy.OverallWarning : SelfMonitoringTaxonomy.OverallHealthy);

        return new SelfMonitoringSnapshotDto
        {
            OverallStatus = overall,
            TenantId = tenantId,
            LastEvaluatedAtUtc = evaluatedAtUtc,
            ActiveConditionCount = activeCount,
            SilentAgentCount = silentAssets.Count(a => a.AssetType == SelfMonitoringTaxonomy.AssetTypeAgent),
            SilentLogSourceCount = silentAssets.Count(a => a.AssetType == SelfMonitoringTaxonomy.AssetTypeLogSource),
            Conditions = conditions,
            SilentAssets = silentAssets,
            Thresholds = new SelfMonitoringThresholdsDto
            {
                CheckIntervalSeconds = (int)_options.EffectiveCheckInterval.TotalSeconds,
                CooldownSeconds = (int)_options.EffectiveCooldown.TotalSeconds,
                DiskCriticalThresholdPercent = _options.EffectiveDiskCriticalThresholdPercent,
                QueueSaturationThresholdPercent = _options.EffectiveQueueSaturationThresholdPercent,
                UdpDropDeltaThreshold = _options.EffectiveUdpDropDeltaThreshold,
                QueueDropDeltaThreshold = _options.EffectiveQueueDropDeltaThreshold,
                SilentAgentThresholdMinutes = _options.EffectiveSilentAgentThresholdMinutes,
                SilentSourceThresholdMinutes = _options.EffectiveSilentSourceThresholdMinutes,
                ObservedSourceLookbackDays = _options.EffectiveObservedSourceLookbackDays
            }
        };
    }
}

/// <summary>
/// Background hosted service that periodically runs <see cref="ISelfMonitoringService.EvaluateAsync"/>.
/// </summary>
public sealed class SelfMonitoringBackgroundService : BackgroundService
{
    private readonly ISelfMonitoringService _monitor;
    private readonly SelfMonitoringOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SelfMonitoringBackgroundService> _logger;

    public SelfMonitoringBackgroundService(
        ISelfMonitoringService monitor,
        IOptions<SelfMonitoringOptions> options,
        ILogger<SelfMonitoringBackgroundService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _monitor = monitor ?? throw new ArgumentNullException(nameof(monitor));
        _options = options?.Value ?? new SelfMonitoringOptions();
        _logger = logger ?? NullLogger<SelfMonitoringBackgroundService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("SIEM background self-monitoring is disabled via configuration.");
            return;
        }

        TimeSpan interval = _options.EffectiveCheckInterval;
        _logger.LogInformation("SIEM background self-monitoring started (interval={IntervalSeconds}s).", (int)interval.TotalSeconds);

        // Initial baseline evaluation shortly after startup so GET /api/self-monitoring returns live state immediately.
        await RunSinglePassSafeAsync(stoppingToken).ConfigureAwait(false);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(interval, _timeProvider, stoppingToken).ConfigureAwait(false);
                await RunSinglePassSafeAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
        }
    }

    private async Task RunSinglePassSafeAsync(CancellationToken stoppingToken)
    {
        try
        {
            await _monitor.EvaluateAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SIEM background self-monitoring evaluation pass failed; retrying next interval.");
        }
    }
}
