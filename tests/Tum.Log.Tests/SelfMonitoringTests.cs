// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.NetFlow;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Unit and in-process API tests for continuous SIEM self-monitoring alerts, dedup/auto-resolve/cooldown lifecycle,
/// unsupported OS behavior, silent agent &amp; log-source detection, tenant isolation, and fail-closed RBAC.
/// </summary>
public sealed class SelfMonitoringTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 10, 6, 0, 0, TimeSpan.Zero);

    private sealed class FakeClock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
        public void Advance(TimeSpan delta) => Now = Now.Add(delta);
    }

    private sealed class FakeUdpProbe : IUdpKernelDropProbe
    {
        public UdpKernelDropReading Reading { get; set; } = new(true, 0, 0);
        public UdpKernelDropReading ReadCounters() => Reading;
    }

    private sealed class FakeQueueProbe : IIngestionQueueProbe
    {
        public List<IngestionQueueReading> Queues { get; set; } = [new("ring_buffer", 0, 1000, 0)];
        public IReadOnlyList<IngestionQueueReading> ReadQueues() => Queues;
    }

    private sealed class FakeDiskProbe : IStorageDiskProbe
    {
        public DiskUsageReading Worm { get; set; } = new(true, true, 40.0, 100_000, 60_000, 30.0, "/var/worm");
        public DiskUsageReading ClickHouse { get; set; } = new(true, false, null, null, null, null, null, "ClickHouse storage is not configured.");

        public Task<DiskUsageReading> ReadWormDiskUsageAsync(CancellationToken cancellationToken = default) => Task.FromResult(Worm);
        public Task<DiskUsageReading> ReadClickHouseDiskUsageAsync(CancellationToken cancellationToken = default) => Task.FromResult(ClickHouse);
    }

    private sealed class FakeAgentFleet : IAgentFleetService
    {
        public List<AgentSummaryDto> Agents { get; } = new();
        public AgentFleetSummaryResponse GetFleetSummary() => new() { TotalAgents = Agents.Count, Agents = Agents.ToList() };
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
    }

    private sealed class TenantScopedFakeIncidents : IIncidentManagementService
    {
        private readonly ConcurrentDictionary<string, List<SecurityIncidentDto>> _byTenant = new(StringComparer.Ordinal);
        private int _seq;

        public bool FailList { get; set; }
        public bool FailCreate { get; set; }
        public bool FailUpdate { get; set; }

        public IReadOnlyList<SecurityIncidentDto> ForTenant(string tenantId)
            => _byTenant.TryGetValue(tenantId, out var list) ? list.ToList() : Array.Empty<SecurityIncidentDto>();

        public IncidentListResponse ListIncidents(
            string? statusFilter = null,
            string? assigneeFilter = null,
            string? tierFilter = null,
            string? slaFilter = null)
        {
            if (FailList) throw new InvalidOperationException("store unavailable");
            string tenant = TenantScope.Current ?? TenantIds.Default;
            var items = ForTenant(tenant);
            return new IncidentListResponse
            {
                TotalCount = items.Count,
                OpenCount = items.Count(i => i.Status == "open"),
                ResolvedCount = items.Count(i => i.Status == "resolved"),
                Items = items
            };
        }

        public SecurityIncidentDto CreateIncident(CreateIncidentRequest request, string createdBy)
        {
            if (FailCreate) throw new InvalidOperationException("store unavailable");
            string tenant = TenantScope.Current ?? TenantIds.Default;
            int id = Interlocked.Increment(ref _seq);
            var dto = new SecurityIncidentDto
            {
                IncidentId = $"INC-TEST-{id:D4}",
                Title = request.Title,
                Severity = request.Severity,
                Status = "open",
                Category = request.Category,
                Description = request.Description ?? string.Empty,
                CreatedBy = createdBy,
                SourceIp = request.SourceIp,
                CreatedAtUtc = DateTimeOffset.UtcNow,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
            var list = _byTenant.GetOrAdd(tenant, _ => new List<SecurityIncidentDto>());
            lock (list)
            {
                list.Add(dto);
            }
            return dto;
        }

        public SecurityIncidentDto? GetIncident(string incidentId)
            => ForTenant(TenantScope.Current ?? TenantIds.Default).FirstOrDefault(i => i.IncidentId == incidentId);

        /// <summary>Applies the same lifecycle matrix and reason-code rule as the real incident service.</summary>
        public SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor, bool selfAssignOnly = false)
        {
            if (FailUpdate) throw new InvalidOperationException("store unavailable");
            string tenant = TenantScope.Current ?? TenantIds.Default;
            if (!_byTenant.TryGetValue(tenant, out var list))
            {
                return null;
            }

            lock (list)
            {
                int idx = list.FindIndex(i => i.IncidentId == incidentId);
                if (idx < 0)
                {
                    return null;
                }

                var current = list[idx];
                if (request.Status != null && !string.Equals(request.Status, current.Status, StringComparison.OrdinalIgnoreCase))
                {
                    if (!IncidentWorkflowRules.CanTransition(current.Status, request.Status))
                    {
                        throw new InvalidOperationException($"Invalid lifecycle transition from '{current.Status}' to '{request.Status}'.");
                    }

                    if (IncidentWorkflowRules.IsClosingStatus(request.Status) && string.IsNullOrWhiteSpace(request.ResolutionReasonCode))
                    {
                        throw new ArgumentException("Closing an incident requires a resolutionReasonCode.");
                    }
                }

                var notes = current.Notes.ToList();
                if (!string.IsNullOrWhiteSpace(request.AppendNote))
                {
                    notes.Add(new IncidentNoteDto { NoteId = $"n-{notes.Count + 1}", Author = actor, Content = request.AppendNote, CreatedAtUtc = DateTimeOffset.UtcNow });
                }

                var updated = current with
                {
                    Status = request.Status ?? current.Status,
                    ResolutionReasonCode = request.ResolutionReasonCode ?? current.ResolutionReasonCode,
                    Severity = request.Severity ?? current.Severity,
                    Notes = notes,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                };
                list[idx] = updated;
                return updated;
            }
        }

        public SecurityIncidentDto? AssignIncident(string incidentId, AssignIncidentRequest request, string actor, bool selfAssignOnly = false)
            => throw new NotSupportedException();

        public SecurityIncidentDto? TransitionIncident(string incidentId, TransitionIncidentRequest request, string actor)
            => throw new NotSupportedException();

        public SecurityIncidentDto? AddNote(string incidentId, AddIncidentNoteRequest request, string actor)
            => throw new NotSupportedException();

        public IncidentSlaConfigDto GetSlaConfig() => new();

        public IncidentSlaConfigDto UpdateSlaConfig(UpdateIncidentSlaConfigRequest request, string actor)
            => throw new NotSupportedException();

        public Task<int> EvaluateSlaBreachesAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);

        public bool DeleteIncident(string incidentId) => false;
    }

    private sealed class TenantCapturingAlertDispatcher : IAlertDispatcher
    {
        public List<(string TenantId, AlertNotification Alert)> Dispatched { get; } = new();
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            string tenant = TenantScope.Current ?? TenantIds.Default;
            lock (Dispatched)
            {
                Dispatched.Add((tenant, alert));
            }
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static (SelfMonitoringService Monitor, FakeClock Clock, FakeUdpProbe Udp, FakeQueueProbe Queue, FakeDiskProbe Disk, FakeAgentFleet Fleet, LogSourceActivityTracker Sources, TenantScopedFakeIncidents Incidents, TenantCapturingAlertDispatcher Alerts)
        CreateHarness(SelfMonitoringOptions? options = null)
    {
        var opts = options ?? new SelfMonitoringOptions
        {
            CheckIntervalSeconds = 60,
            CooldownSeconds = 300,
            DiskCriticalThresholdPercent = 85.0,
            QueueSaturationThresholdPercent = 80.0,
            UdpDropDeltaThreshold = 1,
            QueueDropDeltaThreshold = 1,
            SilentAgentThresholdMinutes = 15,
            SilentSourceThresholdMinutes = 60,
            ObservedSourceLookbackDays = 7
        };

        var clock = new FakeClock(T0);
        var udp = new FakeUdpProbe();
        var queue = new FakeQueueProbe();
        var disk = new FakeDiskProbe();
        var fleet = new FakeAgentFleet();
        var sources = new LogSourceActivityTracker(Options.Create(opts), clock);
        var incidents = new TenantScopedFakeIncidents();
        var alerts = new TenantCapturingAlertDispatcher();

        var monitor = new SelfMonitoringService(
            Options.Create(opts),
            udp,
            queue,
            disk,
            fleet,
            sources,
            incidents,
            alerts,
            clock,
            NullLogger<SelfMonitoringService>.Instance);

        return (monitor, clock, udp, queue, disk, fleet, sources, incidents, alerts);
    }

    // =========================================================================
    // 1. UDP Kernel Drops (Raise, Dedup, Resolve, Cooldown, Wrap, Unsupported OS)
    // =========================================================================

    [Fact]
    public async Task Udp_Kernel_Drops_Raise_Dedup_AutoResolve_Cooldown_And_ReRaise()
    {
        var (monitor, clock, udp, _, _, _, _, incidents, alerts) = CreateHarness();

        // Pass 1: baseline (InErrors=10, RcvbufErrors=2) -> healthy, no alert
        udp.Reading = new UdpKernelDropReading(true, 10, 2);
        var snap1 = await monitor.EvaluateAsync();
        Assert.Equal(SelfMonitoringTaxonomy.OverallHealthy, snap1.OverallStatus);
        Assert.Empty(incidents.ForTenant(TenantIds.Default));
        Assert.Empty(alerts.Dispatched);

        // Pass 2: +3 drops -> fires, opens 1 SELF_MONITORING incident + 1 alert
        clock.Advance(TimeSpan.FromMinutes(1));
        udp.Reading = new UdpKernelDropReading(true, 12, 3);
        var snap2 = await monitor.EvaluateAsync();
        Assert.Equal(1, snap2.ActiveConditionCount);
        var udpCond = Assert.Single(snap2.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindUdpKernelDrops);
        Assert.Equal(SelfMonitoringTaxonomy.StatusFiring, udpCond.Status);
        Assert.Equal(3, udpCond.ObservedValue);
        Assert.NotNull(udpCond.IncidentId);
        var inc1 = Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Equal(SelfMonitoringTaxonomy.Category, inc1.Category);
        Assert.Equal("open", inc1.Status);
        Assert.Single(alerts.Dispatched, a => a.Alert.StandardAction == "SELF_MONITORING_UDP_DROPS");

        // Pass 3: still dropping -> DEDUP (no second incident or alert)
        clock.Advance(TimeSpan.FromMinutes(1));
        udp.Reading = new UdpKernelDropReading(true, 15, 5);
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);

        // Pass 4: drops stop -> auto-resolves open incident
        clock.Advance(TimeSpan.FromMinutes(1));
        var snap4 = await monitor.EvaluateAsync();
        Assert.Equal(0, snap4.ActiveConditionCount);
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[0].Status);

        // Pass 5: re-triggers INSIDE 300s cooldown (only 120s elapsed) -> suppressed
        clock.Advance(TimeSpan.FromSeconds(120));
        udp.Reading = new UdpKernelDropReading(true, 18, 5);
        var snap5 = await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);
        var suppressedCond = Assert.Single(snap5.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindUdpKernelDrops);
        Assert.Null(suppressedCond.IncidentId);
        Assert.Contains("cooldown", suppressedCond.Detail, StringComparison.OrdinalIgnoreCase);

        // Pass 6: re-triggers AFTER 300s cooldown elapsed -> raises new incident & alert
        clock.Advance(TimeSpan.FromSeconds(200));
        udp.Reading = new UdpKernelDropReading(true, 22, 5);
        await monitor.EvaluateAsync();
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);
        Assert.Equal("open", incidents.ForTenant(TenantIds.Default)[1].Status);
        Assert.Equal(2, alerts.Dispatched.Count);
    }

    [Fact]
    public async Task Udp_Kernel_Drops_Counter_Reset_Does_Not_False_Alert()
    {
        var (monitor, clock, udp, _, _, _, _, incidents, alerts) = CreateHarness();
        udp.Reading = new UdpKernelDropReading(true, 100, 50);
        await monitor.EvaluateAsync();

        // Kernel counter resets below prior baseline
        clock.Advance(TimeSpan.FromMinutes(1));
        udp.Reading = new UdpKernelDropReading(true, 2, 1);
        var snap = await monitor.EvaluateAsync();

        Assert.Equal(0, snap.ActiveConditionCount);
        Assert.Empty(incidents.ForTenant(TenantIds.Default));
        Assert.Empty(alerts.Dispatched);
    }

    [Fact]
    public async Task Udp_Kernel_Drops_Unsupported_Os_Reports_Unsupported_Without_Fabrication()
    {
        var (monitor, _, udp, _, _, _, _, incidents, alerts) = CreateHarness();
        udp.Reading = new UdpKernelDropReading(false, null, null, "UDP kernel drop counters (/proc/net/snmp) are only supported on Linux hosts.");

        var snap = await monitor.EvaluateAsync();
        var cond = Assert.Single(snap.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindUdpKernelDrops);
        Assert.Equal(SelfMonitoringTaxonomy.StatusUnsupported, cond.Status);
        Assert.Null(cond.ObservedValue);
        Assert.Contains("Linux", cond.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(incidents.ForTenant(TenantIds.Default));
        Assert.Empty(alerts.Dispatched);
    }

    [Fact]
    public void LinuxProcUdpKernelDropProbe_Parses_Real_ProcNetSnmp_And_Reports_Unsupported_On_NonLinux()
    {
        var nonLinux = new LinuxProcUdpKernelDropProbe(isLinux: () => false);
        var nonLinuxReading = nonLinux.ReadCounters();
        Assert.False(nonLinuxReading.Supported);
        Assert.Null(nonLinuxReading.InErrors);
        Assert.Null(nonLinuxReading.RcvbufErrors);

        const string sampleProcNetSnmp =
            "Ip: Forwarding DefaultTTL InReceives\n" +
            "Ip: 1 64 1000\n" +
            "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors\n" +
            "Udp: 98765 3 42 54321 17 0 1\n";

        var parsed = LinuxProcUdpKernelDropProbe.ParseProcNetSnmp(sampleProcNetSnmp);
        Assert.True(parsed.Supported);
        Assert.Equal(42, parsed.InErrors);
        Assert.Equal(17, parsed.RcvbufErrors);

        var malformed = LinuxProcUdpKernelDropProbe.ParseProcNetSnmp("Ip: Forwarding\nIp: 1\n");
        Assert.False(malformed.Supported);
        Assert.Null(malformed.InErrors);
    }

    // =========================================================================
    // 2. Ingestion Queue / Ring-Buffer Saturation & Drops
    // =========================================================================

    [Fact]
    public async Task Ingestion_Queue_Saturation_And_Drops_Raise_Dedup_Resolve_And_Cooldown()
    {
        var (monitor, clock, _, queue, _, _, _, incidents, alerts) = CreateHarness();

        // Boundary: 79.9% (799/1000) with 0 drops -> healthy
        queue.Queues = [new("syslog", 799, 1000, 0)];
        var snapHealthy = await monitor.EvaluateAsync();
        Assert.Equal(0, snapHealthy.ActiveConditionCount);

        // Exact boundary: 80.0% (800/1000) -> fires High
        clock.Advance(TimeSpan.FromMinutes(1));
        queue.Queues = [new("syslog", 800, 1000, 0)];
        var snapFire = await monitor.EvaluateAsync();
        var qCond = Assert.Single(snapFire.Conditions, c => c.ConditionKey == "ingestion_queue_saturation:syslog");
        Assert.Equal(SelfMonitoringTaxonomy.StatusFiring, qCond.Status);
        Assert.Equal(80.0, qCond.ObservedValue);
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched, a => a.Alert.StandardAction == "SELF_MONITORING_QUEUE_SATURATION");

        // Still saturated -> deduped
        clock.Advance(TimeSpan.FromMinutes(1));
        queue.Queues = [new("syslog", 950, 1000, 0)];
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));

        // Drains back to 10% -> auto-resolves
        clock.Advance(TimeSpan.FromMinutes(1));
        queue.Queues = [new("syslog", 100, 1000, 0)];
        await monitor.EvaluateAsync();
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[0].Status);

        // Low depth (5%) but new drop occurs BEFORE cooldown -> suppressed
        clock.Advance(TimeSpan.FromSeconds(60));
        queue.Queues = [new("syslog", 50, 1000, 4)];
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));

        // After cooldown, new drop occurs -> re-raises Critical
        clock.Advance(TimeSpan.FromSeconds(260));
        queue.Queues = [new("syslog", 50, 1000, 9)];
        await monitor.EvaluateAsync();
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);
        Assert.Equal("Critical", incidents.ForTenant(TenantIds.Default)[1].Severity);
    }

    // =========================================================================
    // 3. WORM & ClickHouse Disk Usage Watermarks
    // =========================================================================

    [Fact]
    public async Task Worm_And_ClickHouse_Disk_Usage_Threshold_Boundaries_Resolve_And_Cooldown()
    {
        var (monitor, clock, _, _, disk, _, _, incidents, alerts) = CreateHarness();

        // Below threshold (84.9%) -> healthy; ClickHouse unconfigured -> unsupported
        disk.Worm = new(true, true, 84.9, 1_000_000, 151_000, 12.0, "/worm");
        disk.ClickHouse = new(true, false, null, null, null, null, null, "ClickHouse storage is not configured.");
        var snap1 = await monitor.EvaluateAsync();
        Assert.Equal(0, snap1.ActiveConditionCount);
        var chUnconf = Assert.Single(snap1.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindClickHouseDiskUsage);
        Assert.Equal(SelfMonitoringTaxonomy.StatusUnsupported, chUnconf.Status);

        // Exact threshold 85.0% on both WORM and ClickHouse -> both fire Critical
        clock.Advance(TimeSpan.FromMinutes(1));
        disk.Worm = new(true, true, 85.0, 1_000_000, 150_000, 5.0, "/worm");
        disk.ClickHouse = new(true, true, 88.5, 2_000_000, 230_000, null, "default");
        var snap2 = await monitor.EvaluateAsync();
        Assert.Equal(SelfMonitoringTaxonomy.OverallCritical, snap2.OverallStatus);
        Assert.Equal(2, snap2.ActiveConditionCount);
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);
        Assert.All(incidents.ForTenant(TenantIds.Default), i => Assert.Equal("Critical", i.Severity));
        Assert.Contains(alerts.Dispatched, a => a.Alert.StandardAction == "SELF_MONITORING_WORM_DISK");
        Assert.Contains(alerts.Dispatched, a => a.Alert.StandardAction == "SELF_MONITORING_CLICKHOUSE_DISK");

        // Dedup while still >= 85%
        clock.Advance(TimeSpan.FromMinutes(1));
        await monitor.EvaluateAsync();
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);

        // Both recover -> auto-resolve
        clock.Advance(TimeSpan.FromMinutes(1));
        disk.Worm = new(true, true, 70.0, 1_000_000, 300_000, 20.0, "/worm");
        disk.ClickHouse = new(true, true, 72.0, 2_000_000, 560_000, null, "default");
        await monitor.EvaluateAsync();
        Assert.All(incidents.ForTenant(TenantIds.Default), i => Assert.Equal("resolved", i.Status));

        // ClickHouse probe error -> surfaces honest error status without fabricating percentage
        clock.Advance(TimeSpan.FromMinutes(1));
        disk.ClickHouse = new(true, true, null, null, null, null, null, "Connection refused");
        var snapErr = await monitor.EvaluateAsync();
        var chErr = Assert.Single(snapErr.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindClickHouseDiskUsage);
        Assert.Equal(SelfMonitoringTaxonomy.StatusError, chErr.Status);
        Assert.Null(chErr.ObservedValue);
        Assert.Equal(SelfMonitoringTaxonomy.OverallWarning, snapErr.OverallStatus);
    }

    [Fact]
    public void ClickHouseSinkAdapter_ParseSystemDisksTsv_Parses_Valid_Rows_And_Ignores_Malformed()
    {
        const string tsv = "default\t1500\t10000\narchive\t500\t10000\nbadrow\tnotanumber\t100\nzero\t0\t0\n";
        var disks = ClickHouseSinkAdapter.ParseSystemDisksTsv(tsv);
        Assert.Equal(2, disks.Count);
        Assert.Equal("default", disks[0].DiskName);
        Assert.Equal(85.0, disks[0].UsedPercent);
        Assert.Equal("archive", disks[1].DiskName);
        Assert.Equal(95.0, disks[1].UsedPercent);
    }

    // =========================================================================
    // 4. Silent Registered Agents (Boundaries, Resolve, Cooldown, Deletion)
    // =========================================================================

    [Fact]
    public async Task Silent_Agents_Respect_Exact_Threshold_Boundaries_And_Lifecycle()
    {
        var (monitor, clock, _, _, _, fleet, _, incidents, alerts) = CreateHarness();
        fleet.Agents.Add(new AgentSummaryDto
        {
            AgentId = "agt-1",
            Hostname = "db-prod-01",
            IpAddress = "10.0.1.20",
            TenantId = TenantIds.Default,
            LastHeartbeatUtc = T0
        });
        fleet.Agents.Add(new AgentSummaryDto
        {
            AgentId = "agt-pending",
            Hostname = "new-host",
            TenantId = TenantIds.Default,
            LastHeartbeatUtc = null // Pending enrollment: must never alert
        });

        // Threshold is 15 min: 14m59s -> healthy
        clock.Now = T0.AddMinutes(15).AddSeconds(-1);
        Assert.Equal(0, (await monitor.EvaluateAsync()).SilentAgentCount);

        // Exact boundary 15m00s -> still healthy (silence > threshold)
        clock.Now = T0.AddMinutes(15);
        Assert.Equal(0, (await monitor.EvaluateAsync()).SilentAgentCount);

        // 15m01s -> silent!
        clock.Now = T0.AddMinutes(15).AddSeconds(1);
        var snapFire = await monitor.EvaluateAsync();
        Assert.Equal(1, snapFire.SilentAgentCount);
        var silent = Assert.Single(snapFire.SilentAssets);
        Assert.Equal("agt-1", silent.AssetId);
        Assert.Equal(SelfMonitoringTaxonomy.AssetTypeAgent, silent.AssetType);
        Assert.NotNull(silent.IncidentId);
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched, a => a.Alert.StandardAction == "SELF_MONITORING_SILENT_AGENT");

        // Heartbeat resumes -> auto-resolves
        clock.Now = T0.AddMinutes(20);
        fleet.Agents[0] = fleet.Agents[0] with { LastHeartbeatUtc = clock.Now };
        var snapResolved = await monitor.EvaluateAsync();
        Assert.Equal(0, snapResolved.SilentAgentCount);
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[0].Status);

        // Goes silent again after cooldown (> 300s after resolve) -> re-raises
        clock.Now = T0.AddMinutes(40);
        await monitor.EvaluateAsync();
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);

        // Agent removed while incident open -> auto-resolves cleanly
        fleet.Agents.RemoveAt(0);
        clock.Advance(TimeSpan.FromMinutes(1));
        var snapGone = await monitor.EvaluateAsync();
        Assert.Equal(0, snapGone.SilentAgentCount);
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[1].Status);
    }

    // =========================================================================
    // 5. Silent Expected & Observed Log Sources
    // =========================================================================

    [Fact]
    public async Task Expected_And_Observed_Log_Sources_Detect_Silence_And_Resolve_On_Resume()
    {
        var opts = new SelfMonitoringOptions
        {
            CooldownSeconds = 60,
            SilentSourceThresholdMinutes = 30,
            ObservedSourceLookbackDays = 7,
            ExpectedLogSources =
            [
                new ExpectedLogSourceOption { SourceId = "fw-perimeter-01", TenantId = TenantIds.Default, SilenceThresholdMinutes = 10 }
            ]
        };
        var (monitor, clock, _, _, _, _, sources, incidents, alerts) = CreateHarness(opts);

        // Record activity for an auto-observed source at T0
        sources.RecordEntry(TenantIds.Default, new TumLogEntry
        {
            ApplicationName = "nginx-edge",
            TimestampUtc = T0,
            Attributes = new Dictionary<string, string> { [TumLogAttributes.Hostname] = "edge-gw-01" }
        });

        // At T0+5m: neither expected (threshold 10m) nor observed (threshold 30m) is silent
        clock.Now = T0.AddMinutes(5);
        Assert.Equal(0, (await monitor.EvaluateAsync()).SilentLogSourceCount);

        // At T0+11m: expected source (never sent since startup, threshold 10m) fires; observed source still healthy
        clock.Now = T0.AddMinutes(11);
        var snap11 = await monitor.EvaluateAsync();
        Assert.Equal(1, snap11.SilentLogSourceCount);
        Assert.Equal("fw-perimeter-01", snap11.SilentAssets[0].AssetId);
        Assert.True(snap11.SilentAssets[0].IsExpectedConfigured);

        // At T0+31m: observed source also fires (threshold 30m)
        clock.Now = T0.AddMinutes(31);
        var snap31 = await monitor.EvaluateAsync();
        Assert.Equal(2, snap31.SilentLogSourceCount);
        Assert.Contains(snap31.SilentAssets, a => a.AssetId == "edge-gw-01" && !a.IsExpectedConfigured);
        Assert.Equal(2, incidents.ForTenant(TenantIds.Default).Count);
        Assert.Equal(2, alerts.Dispatched.Count(a => a.Alert.StandardAction == "SELF_MONITORING_SILENT_SOURCE"));

        // Data resumes from fw-perimeter-01 -> auto-resolves its incident while edge-gw-01 stays open
        sources.RecordActivity(TenantIds.Default, "fw-perimeter-01", T0.AddMinutes(32));
        clock.Now = T0.AddMinutes(32);
        var snap32 = await monitor.EvaluateAsync();
        Assert.Equal(1, snap32.SilentLogSourceCount);
        Assert.Equal("edge-gw-01", snap32.SilentAssets[0].AssetId);
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[0].Status);
        Assert.Equal("open", incidents.ForTenant(TenantIds.Default)[1].Status);

        // Observed source ages past 7-day lookback -> auto-resolves & stops reporting
        clock.Now = T0.AddDays(8);
        sources.RecordActivity(TenantIds.Default, "fw-perimeter-01", clock.Now);
        var snapAged = await monitor.EvaluateAsync();
        Assert.Equal(0, snapAged.SilentLogSourceCount);
        Assert.Equal("resolved", incidents.ForTenant(TenantIds.Default)[1].Status);
    }

    [Fact]
    public void LogSourceActivityTracker_Enforces_PerTenant_Cap_And_Ignores_SelfMonitoring_Entries()
    {
        var opts = new SelfMonitoringOptions { MaxObservedSourcesPerTenant = 2 };
        var clock = new FakeClock(T0);
        var tracker = new LogSourceActivityTracker(Options.Create(opts), clock);

        // Internal self-monitoring entry must be ignored
        tracker.RecordEntry(TenantIds.Default, new TumLogEntry
        {
            StandardAction = "SELF_MONITORING_WORM_DISK",
            ApplicationName = "TUM-OpenSIEM-SelfMonitor",
            TimestampUtc = T0
        });
        Assert.Empty(tracker.GetObservedSources());

        tracker.RecordActivity(TenantIds.Default, "src-1", T0);
        tracker.RecordActivity(TenantIds.Default, "src-2", T0.AddMinutes(1));
        tracker.RecordActivity(TenantIds.Default, "src-3", T0.AddMinutes(2));

        var observed = tracker.GetObservedSources();
        Assert.Equal(2, observed.Count);
        Assert.DoesNotContain(observed, s => s.SourceId == "src-1");
        Assert.Contains(observed, s => s.SourceId == "src-2");
        Assert.Contains(observed, s => s.SourceId == "src-3");
    }

    // =========================================================================
    // 6. Strict Multi-Tenant Isolation
    // =========================================================================

    [Fact]
    public async Task Silent_Assets_Incidents_Alerts_And_Snapshots_Are_Strictly_Tenant_Isolated()
    {
        var opts = new SelfMonitoringOptions
        {
            SilentAgentThresholdMinutes = 10,
            SilentSourceThresholdMinutes = 10,
            ExpectedLogSources =
            [
                new ExpectedLogSourceOption { SourceId = "acme-fw", TenantId = "acme" },
                new ExpectedLogSourceOption { SourceId = "beta-fw", TenantId = "beta" }
            ]
        };
        var (monitor, clock, _, _, disk, fleet, _, incidents, alerts) = CreateHarness(opts);
        disk.Worm = new(true, true, 90.0, 1_000_000, 100_000, 2.0, "/worm"); // Platform condition

        fleet.Agents.Add(new AgentSummaryDto { AgentId = "agt-acme", Hostname = "acme-host", TenantId = "acme", LastHeartbeatUtc = T0 });
        fleet.Agents.Add(new AgentSummaryDto { AgentId = "agt-beta", Hostname = "beta-host", TenantId = "beta", LastHeartbeatUtc = T0 });

        clock.Now = T0.AddMinutes(15);
        await monitor.EvaluateAsync();

        // Incidents & alerts land in each tenant's own store/dispatcher scope
        Assert.Equal(2, incidents.ForTenant("acme").Count);
        Assert.All(incidents.ForTenant("acme"), i => Assert.Contains("acme", i.Title, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, incidents.ForTenant("beta").Count);
        Assert.All(incidents.ForTenant("beta"), i => Assert.Contains("beta", i.Title, StringComparison.OrdinalIgnoreCase));
        Assert.Single(incidents.ForTenant(TenantIds.Default)); // Only the platform WORM disk incident

        Assert.Equal(2, alerts.Dispatched.Count(a => a.TenantId == "acme"));
        Assert.Equal(2, alerts.Dispatched.Count(a => a.TenantId == "beta"));
        Assert.Single(alerts.Dispatched, a => a.TenantId == TenantIds.Default);

        // Snapshots enforce strict tenant isolation
        var acmeSnap = monitor.GetSnapshot("acme");
        Assert.Equal(2, acmeSnap.SilentAssets.Count);
        Assert.All(acmeSnap.SilentAssets, a => Assert.Equal("acme", a.TenantId));
        Assert.DoesNotContain(acmeSnap.Conditions, c => c.IsPlatformScope || c.TenantId != "acme");

        var betaSnap = monitor.GetSnapshot("beta");
        Assert.Equal(2, betaSnap.SilentAssets.Count);
        Assert.All(betaSnap.SilentAssets, a => Assert.Equal("beta", a.TenantId));
        Assert.DoesNotContain(betaSnap.Conditions, c => c.IsPlatformScope || c.TenantId != "beta");

        var defaultSnap = monitor.GetSnapshot(TenantIds.Default);
        Assert.Empty(defaultSnap.SilentAssets);
        Assert.Contains(defaultSnap.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindWormDiskUsage && c.Status == SelfMonitoringTaxonomy.StatusFiring);
        Assert.DoesNotContain(defaultSnap.Conditions, c => c.TenantId != TenantIds.Default);
    }

    // =========================================================================
    // 7. In-Process HTTP API & RBAC Fail-Closed Verification
    // =========================================================================

    [Fact]
    public async Task SelfMonitoring_Api_Enforces_Auth_Rbac_And_Tenant_Isolation()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "selfmon_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        WebApplication? app = null;
        var clients = new List<HttpClient>();

        try
        {
            var clock = new FakeClock(T0);
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = tempDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_selfmon",
                ["Siem:Tenancy:Enabled"] = "true",
                ["Siem:SelfMonitoring:Enabled"] = "false", // Driven deterministically via EvaluateAsync below
                ["Siem:SelfMonitoring:SilentSourceThresholdMinutes"] = "10",
                ["Siem:SelfMonitoring:ExpectedLogSources:0:SourceId"] = "acme-router",
                ["Siem:SelfMonitoring:ExpectedLogSources:0:TenantId"] = "acme",
                ["Siem:SelfMonitoring:ExpectedLogSources:1:SourceId"] = "beta-router",
                ["Siem:SelfMonitoring:ExpectedLogSources:1:TenantId"] = "beta",
                ["Auth:SigningKey"] = "self-monitoring-test-signing-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "SelfMonAdmin!2026"
            });
            builder.Services.AddSingleton<TimeProvider>(clock);
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(SelfMonitoringController).Assembly);
            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            Uri baseAddress = new(app.Urls.First());

            // 1. Unauthenticated request -> 401 Unauthorized
            var anonClient = new HttpClient { BaseAddress = baseAddress };
            clients.Add(anonClient);
            var anonRes = await anonClient.GetAsync("/api/self-monitoring");
            Assert.Equal(HttpStatusCode.Unauthorized, anonRes.StatusCode);

            // Login as platform admin
            async Task<HttpClient> LoginAsync(string username, string password)
            {
                var c = new HttpClient { BaseAddress = baseAddress };
                clients.Add(c);
                var loginRes = await c.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
                loginRes.EnsureSuccessStatusCode();
                var login = (await loginRes.Content.ReadFromJsonAsync<LoginResponse>())!;
                c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
                return c;
            }

            var platformAdmin = await LoginAsync("admin", "SelfMonAdmin!2026");

            // 2. Create user WITHOUT radar:read permission -> 403 Forbidden (fail-closed)
            var noRadarRes = await platformAdmin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "limited.user",
                Password = "LimitedUser!2026",
                Role = AdminUserRoles.SocAnalyst,
                Permissions = [SiemPermissions.LogsRead]
            });
            Assert.Equal(HttpStatusCode.Created, noRadarRes.StatusCode);
            var limitedClient = await LoginAsync("limited.user", "LimitedUser!2026");
            var forbiddenRes = await limitedClient.GetAsync("/api/self-monitoring");
            Assert.Equal(HttpStatusCode.Forbidden, forbiddenRes.StatusCode);

            // 3. Create tenant users for acme and beta
            Assert.Equal(HttpStatusCode.Created, (await platformAdmin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "acme.ops",
                Password = "TenantUser!2026",
                Role = AdminUserRoles.SocAnalyst,
                TenantId = "acme"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Created, (await platformAdmin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "beta.ops",
                Password = "TenantUser!2026",
                Role = AdminUserRoles.SocAnalyst,
                TenantId = "beta"
            })).StatusCode);

            // Advance clock past 10m silence threshold and run evaluation
            clock.Advance(TimeSpan.FromMinutes(15));
            var monitor = app.Services.GetRequiredService<ISelfMonitoringService>();
            await monitor.EvaluateAsync();

            // 4. Platform admin gets 200 OK with platform conditions and NO tenant-private assets
            var platformSnap = await platformAdmin.GetFromJsonAsync<SelfMonitoringSnapshotDto>("/api/self-monitoring");
            Assert.NotNull(platformSnap);
            Assert.Equal(TenantIds.Default, platformSnap!.TenantId);
            Assert.NotNull(platformSnap.LastEvaluatedAtUtc);
            Assert.DoesNotContain(platformSnap.SilentAssets, a => a.TenantId != TenantIds.Default);

            // 5. Tenant acme sees ONLY acme-router; tenant beta sees ONLY beta-router
            var acmeClient = await LoginAsync("acme.ops", "TenantUser!2026");
            var betaClient = await LoginAsync("beta.ops", "TenantUser!2026");

            var acmeSnap = await acmeClient.GetFromJsonAsync<SelfMonitoringSnapshotDto>("/api/self-monitoring");
            Assert.NotNull(acmeSnap);
            Assert.Equal("acme", acmeSnap!.TenantId);
            var acmeAsset = Assert.Single(acmeSnap.SilentAssets);
            Assert.Equal("acme-router", acmeAsset.AssetId);
            Assert.DoesNotContain(acmeSnap.Conditions, c => c.IsPlatformScope);

            var betaSnap = await betaClient.GetFromJsonAsync<SelfMonitoringSnapshotDto>("/api/self-monitoring");
            Assert.NotNull(betaSnap);
            Assert.Equal("beta", betaSnap!.TenantId);
            var betaAsset = Assert.Single(betaSnap.SilentAssets);
            Assert.Equal("beta-router", betaAsset.AssetId);
            Assert.DoesNotContain(betaSnap.Conditions, c => c.IsPlatformScope);
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    // =========================================================================
    // 8. External Notification Channels, NetFlow Queue, Fail-Closed Tenant, Hosted Service
    // =========================================================================

    private sealed class ScopeTenantContext : ITenantContext
    {
        public string TenantId => TenantScope.Current ?? TenantIds.Default;
    }

    private sealed class FakeNotificationChannelManager : IAlertChannelManagerService
    {
        private readonly Dictionary<string, List<DispatchableAlertChannel>> _byTenant = new(StringComparer.Ordinal);

        public void AddChannel(string tenantId, DispatchableAlertChannel channel)
        {
            if (!_byTenant.TryGetValue(tenantId, out var list))
            {
                list = new List<DispatchableAlertChannel>();
                _byTenant[tenantId] = list;
            }
            list.Add(channel);
        }

        public IReadOnlyList<DispatchableAlertChannel> GetEnabledDispatchChannels()
        {
            string tenant = TenantScope.Current ?? TenantIds.Default;
            return _byTenant.TryGetValue(tenant, out var list) ? list.ToList() : Array.Empty<DispatchableAlertChannel>();
        }

        public IReadOnlyList<AlertChannelDto> GetChannels() => Array.Empty<AlertChannelDto>();
        public (AlertChannelDto? Channel, string? Error) CreateChannel(CreateAlertChannelRequest request) => throw new NotSupportedException();
        public (AlertChannelDto? Channel, string? Error) UpdateChannel(string channelId, UpdateAlertChannelRequest request) => throw new NotSupportedException();
        public (bool Deleted, string? Error) DeleteChannel(string channelId) => throw new NotSupportedException();
        public Task<(AlertChannelTestResponse? Result, string? Error)> TestChannelAsync(string channelId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class CapturingHttpMessageHandler : HttpMessageHandler
    {
        public List<(Uri Uri, string Body)> Requests { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : string.Empty;
            lock (Requests)
            {
                Requests.Add((request.RequestUri!, body));
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true}") };
        }
    }

    [Fact]
    public async Task SelfMonitoring_Alerts_Deliver_Through_ExternalNotificationService_With_Category_Tag_And_Tenant_Isolation()
    {
        var opts = new SelfMonitoringOptions
        {
            DiskCriticalThresholdPercent = 85.0,
            SilentAgentThresholdMinutes = 10
        };
        var clock = new FakeClock(T0);
        var udp = new FakeUdpProbe();
        var queue = new FakeQueueProbe();
        var disk = new FakeDiskProbe { Worm = new(true, true, 92.0, 1_000_000, 80_000, 1.5, "/worm") };
        var fleet = new FakeAgentFleet();
        fleet.Agents.Add(new AgentSummaryDto
        {
            AgentId = "agt-acme-1",
            Hostname = "acme-sensor",
            TenantId = "acme",
            LastHeartbeatUtc = T0
        });
        var sources = new LogSourceActivityTracker(Options.Create(opts), clock);
        var incidents = new TenantScopedFakeIncidents();

        var channelMgr = new FakeNotificationChannelManager();
        channelMgr.AddChannel(TenantIds.Default, new DispatchableAlertChannel
        {
            Id = "ch-platform",
            Name = "Platform Ops Webhook",
            Type = AlertChannelTypes.Webhook,
            EndpointUrl = "https://ops.example.test/platform-hook",
            MinRiskScore = 50,
            RuleTagFilter = [SelfMonitoringTaxonomy.Category]
        });
        channelMgr.AddChannel("acme", new DispatchableAlertChannel
        {
            Id = "ch-acme",
            Name = "Acme Ops Webhook",
            Type = AlertChannelTypes.Webhook,
            EndpointUrl = "https://ops.example.test/acme-hook",
            MinRiskScore = 50,
            RuleTagFilter = [SelfMonitoringTaxonomy.Category]
        });

        using var handler = new CapturingHttpMessageHandler();
        using var httpClient = new HttpClient(handler);
        var extNotifOpts = Options.Create(new ExternalNotificationOptions
        {
            BlockPrivateIps = false,
            MaxRetries = 1,
            InitialBackoffMs = 0,
            AllowedHosts = ["ops.example.test"]
        });
        var extService = new ExternalNotificationService(
            channelMgr,
            directHttpClient: httpClient,
            options: extNotifOpts,
            timeProvider: clock);
        var innerDispatcher = new TenantCapturingAlertDispatcher();
        var dispatcher = new ExternalNotificationDispatcher(innerDispatcher, extService, new ScopeTenantContext());

        var monitor = new SelfMonitoringService(
            Options.Create(opts),
            udp,
            queue,
            disk,
            fleet,
            sources,
            incidents,
            dispatcher,
            clock,
            NullLogger<SelfMonitoringService>.Instance);

        clock.Advance(TimeSpan.FromMinutes(15));
        await monitor.EvaluateAsync();

        // Both platform WORM alert and acme silent-agent alert matched RuleTagFilter=["SELF_MONITORING"]
        // and were delivered strictly to each tenant's own webhook endpoint.
        Assert.Equal(2, handler.Requests.Count);
        Assert.Single(handler.Requests, r => r.Uri.AbsoluteUri == "https://ops.example.test/platform-hook" && r.Body.Contains("WORM", StringComparison.OrdinalIgnoreCase));
        Assert.Single(handler.Requests, r => r.Uri.AbsoluteUri == "https://ops.example.test/acme-hook" && r.Body.Contains("acme-sensor", StringComparison.OrdinalIgnoreCase));

        var defaultDeliveries = extService.GetRecentDeliveries(TenantIds.Default);
        var acmeDeliveries = extService.GetRecentDeliveries("acme");
        Assert.Single(defaultDeliveries, d => d.ChannelId == "ch-platform" && d.Succeeded);
        Assert.Single(acmeDeliveries, d => d.ChannelId == "ch-acme" && d.Succeeded);
    }

    [Fact]
    public void PipelineIngestionQueueProbe_Includes_NetFlow_Listener_Queue_Metrics()
    {
        var services = new ServiceCollection().BuildServiceProvider();
        using var netFlow = new NetFlowListenerService(
            Options.Create(new NetFlowListenerOptions { UdpPort = 2055, QueueCapacity = 256 }),
            services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<NetFlowListenerService>.Instance);

        var probe = new PipelineIngestionQueueProbe(netFlowListener: netFlow);
        var readings = probe.ReadQueues();

        var nf = Assert.Single(readings);
        Assert.Equal("netflow", nf.QueueName);
        Assert.Equal(0, nf.Depth);
        Assert.Equal(256, nf.Capacity);
        Assert.Equal(0L, nf.TotalDropped);
    }

    [Fact]
    public async Task GetSnapshot_Fails_Closed_For_Invalid_TenantId()
    {
        var (monitor, _, _, _, disk, _, _, _, _) = CreateHarness();
        disk.Worm = new(true, true, 92.0, 1_000_000, 80_000, 2.0, "/worm");
        await monitor.EvaluateAsync();

        var defaultSnap = monitor.GetSnapshot(TenantIds.Default);
        Assert.Equal(SelfMonitoringTaxonomy.OverallCritical, defaultSnap.OverallStatus);
        Assert.NotEmpty(defaultSnap.Conditions);

        var invalidSnap = monitor.GetSnapshot("../evil-tenant!");
        Assert.Equal(SelfMonitoringTaxonomy.OverallHealthy, invalidSnap.OverallStatus);
        Assert.Empty(invalidSnap.Conditions);
        Assert.Empty(invalidSnap.SilentAssets);
    }

    [Fact]
    public async Task SelfMonitoringBackgroundService_Executes_Initial_Pass_When_Enabled_And_NoOps_When_Disabled()
    {
        var (monitorEnabled, _, _, _, diskEnabled, _, _, _, _) = CreateHarness();
        diskEnabled.Worm = new(true, true, 90.0, 1_000_000, 100_000, 3.0, "/worm");

        using var enabledHosted = new SelfMonitoringBackgroundService(
            monitorEnabled,
            Options.Create(new SelfMonitoringOptions { Enabled = true, CheckIntervalSeconds = 60 }));
        await enabledHosted.StartAsync(CancellationToken.None);
        // Wait briefly for the immediate startup evaluation pass to populate LastEvaluatedAtUtc
        for (int i = 0; i < 40 && monitorEnabled.GetSnapshot().LastEvaluatedAtUtc == null; i++)
        {
            await Task.Delay(25);
        }
        await enabledHosted.StopAsync(CancellationToken.None);

        var snap = monitorEnabled.GetSnapshot();
        Assert.NotNull(snap.LastEvaluatedAtUtc);
        Assert.Equal(1, snap.ActiveConditionCount);

        var (monitorDisabled, _, _, _, _, _, _, _, _) = CreateHarness();
        using var disabledHosted = new SelfMonitoringBackgroundService(
            monitorDisabled,
            Options.Create(new SelfMonitoringOptions { Enabled = false }));
        await disabledHosted.StartAsync(CancellationToken.None);
        await Task.Delay(50);
        await disabledHosted.StopAsync(CancellationToken.None);
        Assert.Null(monitorDisabled.GetSnapshot().LastEvaluatedAtUtc);
    }

    // =========================================================================
    // 9. Restart, store failure, probe failure and source identity regressions
    // =========================================================================

    /// <summary>A second monitor over the same incident store: what a server restart looks like.</summary>
    private static SelfMonitoringService Restart(SelfMonitoringOptions opts, FakeClock clock, FakeDiskProbe disk,
        TenantScopedFakeIncidents incidents, TenantCapturingAlertDispatcher alerts)
        => new(Options.Create(opts), new FakeUdpProbe(), new FakeQueueProbe(), disk, new FakeAgentFleet(),
            new LogSourceActivityTracker(Options.Create(opts), clock), incidents, alerts, clock);

    private static DiskUsageReading Worm(double usedPercent) => new(true, true, usedPercent, 1_000_000, 100_000, 2.0, "/worm");

    [Fact]
    public async Task Open_Incident_Survives_Restart_Without_Duplicate_And_Resolves_When_Recovered()
    {
        var (monitor, clock, _, _, disk, _, _, incidents, alerts) = CreateHarness();
        disk.Worm = Worm(92);
        await monitor.EvaluateAsync();
        var original = Assert.Single(incidents.ForTenant(TenantIds.Default));

        var restarted = Restart(new SelfMonitoringOptions(), clock, disk, incidents, alerts);
        var snap = await restarted.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);
        Assert.Equal(original.IncidentId, Assert.Single(snap.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindWormDiskUsage).IncidentId);

        disk.Worm = Worm(40);
        await Restart(new SelfMonitoringOptions(), clock, disk, incidents, alerts).EvaluateAsync();
        Assert.Equal("resolved", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);
    }

    [Fact]
    public async Task Open_Silent_Source_Incident_Is_Not_Resolved_By_Restart_Alone()
    {
        var opts = new SelfMonitoringOptions
        {
            SilentSourceThresholdMinutes = 10,
            ExpectedLogSources = [new ExpectedLogSourceOption { SourceId = "fw-1", TenantId = "acme" }]
        };
        var (monitor, clock, _, _, disk, _, _, incidents, alerts) = CreateHarness(opts);
        clock.Advance(TimeSpan.FromMinutes(11));
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant("acme"));

        var restarted = Restart(opts, clock, disk, incidents, alerts);
        await restarted.EvaluateAsync();

        Assert.Equal("open", Assert.Single(incidents.ForTenant("acme")).Status);
        Assert.Single(alerts.Dispatched);
        Assert.Equal(1, restarted.GetSnapshot("acme").SilentLogSourceCount);
    }

    [Fact]
    public async Task Unreadable_Incident_Store_Defers_Creation_But_Not_The_Alert()
    {
        var (monitor, _, _, _, disk, _, _, incidents, alerts) = CreateHarness();
        disk.Worm = Worm(92);
        incidents.FailList = true;
        await monitor.EvaluateAsync();
        Assert.Empty(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);

        incidents.FailList = false;
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);
    }

    [Fact]
    public async Task Failed_Incident_Creation_Is_Retried_Without_Resending_The_Alert()
    {
        var (monitor, _, _, _, disk, _, _, incidents, alerts) = CreateHarness();
        disk.Worm = Worm(92);
        incidents.FailCreate = true;
        await monitor.EvaluateAsync();
        await monitor.EvaluateAsync();
        Assert.Empty(incidents.ForTenant(TenantIds.Default));

        incidents.FailCreate = false;
        var snap = await monitor.EvaluateAsync();
        await monitor.EvaluateAsync();

        var incident = Assert.Single(incidents.ForTenant(TenantIds.Default));
        Assert.Single(alerts.Dispatched);
        Assert.Equal(incident.IncidentId, Assert.Single(snap.Conditions, c => c.Kind == SelfMonitoringTaxonomy.KindWormDiskUsage).IncidentId);
    }

    [Fact]
    public async Task Failed_Resolution_Is_Retried_And_A_Refiring_Condition_Reuses_The_Open_Case()
    {
        var (monitor, clock, _, _, disk, _, _, incidents, _) = CreateHarness();
        disk.Worm = Worm(92);
        await monitor.EvaluateAsync();

        incidents.FailUpdate = true;
        disk.Worm = Worm(40);
        await monitor.EvaluateAsync();
        Assert.Equal("open", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);

        clock.Advance(TimeSpan.FromSeconds(301)); // past cooldown: the same, still open case carries the new episode
        disk.Worm = Worm(93);
        await monitor.EvaluateAsync();
        Assert.Single(incidents.ForTenant(TenantIds.Default));

        disk.Worm = Worm(40);
        await monitor.EvaluateAsync();
        incidents.FailUpdate = false;
        await monitor.EvaluateAsync();
        Assert.Equal("resolved", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);
    }

    [Fact]
    public async Task Removed_Condition_Keeps_Its_Pending_Resolution_Until_It_Succeeds()
    {
        var (monitor, clock, _, queue, _, _, _, incidents, _) = CreateHarness();
        queue.Queues = [new("syslog", 900, 1000, 0)];
        await monitor.EvaluateAsync();

        incidents.FailUpdate = true;
        queue.Queues = [];
        await monitor.EvaluateAsync();
        clock.Advance(TimeSpan.FromDays(1));
        await monitor.EvaluateAsync();

        incidents.FailUpdate = false;
        await monitor.EvaluateAsync();
        Assert.Equal("resolved", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_Worm_Measurement_Keeps_The_Incident_Open(bool supported)
    {
        var (monitor, _, _, _, disk, _, _, incidents, _) = CreateHarness();
        disk.Worm = Worm(92);
        await monitor.EvaluateAsync();

        disk.Worm = new(supported, true, null, null, null, null, null, "probe failed");
        await monitor.EvaluateAsync();
        Assert.Equal("open", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);

        disk.Worm = Worm(40);
        await monitor.EvaluateAsync();
        Assert.Equal("resolved", Assert.Single(incidents.ForTenant(TenantIds.Default)).Status);
    }

    [Theory]
    [InlineData(120)]
    [InlineData(-120)]
    public void Source_Activity_Uses_The_Collector_Clock(int skewMinutes)
    {
        var tracker = new LogSourceActivityTracker(timeProvider: new FakeClock(T0));
        var entry = new TumLogEntry { ApplicationName = "nginx-edge", TimestampUtc = T0.AddMinutes(skewMinutes) };

        tracker.RecordEntry(TenantIds.Default, entry);

        Assert.Equal(T0, Assert.Single(tracker.GetObservedSources()).LastSeenUtc);
        Assert.Equal(T0.AddMinutes(skewMinutes), entry.TimestampUtc);
    }

    [Fact]
    public void Configured_Sources_Are_Matched_By_Any_Identifier_And_Never_Evicted()
    {
        var opts = new SelfMonitoringOptions
        {
            MaxObservedSourcesPerTenant = 1,
            ExpectedLogSources =
            [
                new ExpectedLogSourceOption { SourceId = "NGINX-Edge", TenantId = "acme" },
                new ExpectedLogSourceOption { SourceId = "10.0.0.7", TenantId = "acme" },
                new ExpectedLogSourceOption { SourceId = " ", TenantId = "acme" }
            ]
        };
        var tracker = new LogSourceActivityTracker(Options.Create(opts), new FakeClock(T0));

        tracker.RecordEntry("acme", new TumLogEntry
        {
            ApplicationName = "nginx-edge",
            ClientIp = "10.0.0.7",
            Attributes = new Dictionary<string, string> { [TumLogAttributes.Hostname] = "edge-gw-01" }
        });
        tracker.RecordActivity("acme", "flood-1", T0);
        tracker.RecordActivity("acme", "flood-2", T0);
        tracker.RecordEntry("beta", new TumLogEntry { ApplicationName = "nginx-edge" });

        var acme = tracker.GetObservedSources().Where(s => s.TenantId == "acme").Select(s => s.SourceId).Order().ToArray();
        Assert.Equal(["10.0.0.7", "flood-2", "NGINX-Edge"], acme);
        Assert.Equal("nginx-edge", Assert.Single(tracker.GetObservedSources(), s => s.TenantId == "beta").SourceId);
    }

    private sealed class TimingOutHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromException<HttpResponseMessage>(new TaskCanceledException("The request timed out."));
    }

    [Fact]
    public async Task ClickHouse_Request_Timeout_Is_A_Probe_Error_But_Caller_Cancellation_Propagates()
    {
        using var http = new HttpClient(new TimingOutHandler());
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { IsEnabled = true, EndpointUri = "http://localhost:8123" }, http);
        var probe = new StorageDiskWatermarkProbe(
            clickHouseOptions: Options.Create(new ClickHouseStorageOptions { Endpoint = "http://localhost:8123" }),
            clickHouseAdapter: adapter);

        var reading = await probe.ReadClickHouseDiskUsageAsync();
        Assert.True(reading.Configured);
        Assert.Null(reading.UsedPercent);
        Assert.Contains("timed out", reading.ErrorOrReason, StringComparison.Ordinal);

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.ReadClickHouseDiskUsageAsync(cancelled.Token));
    }

    [Fact]
    public void Worm_Probe_Resolves_Links_In_Every_Path_Component()
    {
        string root = Path.Combine(Path.GetTempPath(), "selfmon_link_" + Guid.NewGuid().ToString("N"));
        // The temp root itself may sit behind a link (macOS), so expectations are built on the resolved root.
        Directory.CreateDirectory(root);
        string realRoot = StorageDiskWatermarkProbe.ResolveLinks(root);
        string target = Path.Combine(realRoot, "volume", "logs");
        Directory.CreateDirectory(target);
        string link = Path.Combine(realRoot, "siem");
        try
        {
            CreateDirectoryLink(link, Path.Combine(realRoot, "volume"));

            Assert.Equal(target, StorageDiskWatermarkProbe.ResolveLinks(Path.Combine(link, "logs")));
            Assert.Equal(target, StorageDiskWatermarkProbe.ResolveLinks(target));
            Assert.Equal(Path.Combine(target, "missing"), StorageDiskWatermarkProbe.ResolveLinks(Path.Combine(link, "logs", "missing")));
        }
        finally
        {
            if (Directory.Exists(link)) Directory.Delete(link);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Worm_Probe_Refuses_A_Path_Whose_Links_Nest_Past_The_Resolution_Limit()
    {
        // Windows resolves a junction chain, parents included, in one call, so the nesting this builds never reaches the
        // limit there; the check runs where links are followed one component at a time.
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string root = Path.Combine(Path.GetTempPath(), "selfmon_deep_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string realRoot = StorageDiskWatermarkProbe.ResolveLinks(root);
        string deepest = Path.Combine(new[] { realRoot, "real" }.Concat(Enumerable.Repeat("sub", 12)).ToArray());
        Directory.CreateDirectory(deepest);
        var links = new List<string>();
        try
        {
            // link0 -> real; link<i> -> link<i-1>/sub, so resolving link<i> must resolve i links one inside the other.
            string previous = Path.Combine(realRoot, "real");
            for (int i = 0; i <= 10; i++)
            {
                string link = Path.Combine(realRoot, "link" + i);
                CreateDirectoryLink(link, i == 0 ? previous : Path.Combine(previous, "sub"));
                links.Add(link);
                previous = link;
            }

            // Within the limit the whole path is resolved.
            Assert.Equal(
                Path.Combine(new[] { realRoot, "real" }.Concat(Enumerable.Repeat("sub", 3)).ToArray()),
                StorageDiskWatermarkProbe.ResolveLinks(links[3]));
            // Past it the path is only partly resolved, which must not be passed on to measure a volume.
            Assert.Throws<IOException>(() => StorageDiskWatermarkProbe.ResolveLinks(links[10]));
        }
        finally
        {
            foreach (string link in links.AsEnumerable().Reverse())
            {
                if (Directory.Exists(link)) Directory.Delete(link);
            }

            Directory.Delete(root, recursive: true);
        }
    }

    // Windows needs a privilege for symbolic links but not for junctions.
    private static void CreateDirectoryLink(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return;
        }

        using var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true
        })!;
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
    }

    // =========================================================================
    // 10. Auto-resolution through the enforced incident case workflow
    // =========================================================================

    private static SelfMonitoringService MonitorOver(IIncidentManagementService incidents, FakeClock clock, FakeDiskProbe disk)
    {
        var opts = new SelfMonitoringOptions();
        return new SelfMonitoringService(Options.Create(opts), new FakeUdpProbe(), new FakeQueueProbe(), disk, new FakeAgentFleet(),
            new LogSourceActivityTracker(Options.Create(opts), clock), incidents, new TenantCapturingAlertDispatcher(), clock);
    }

    [Fact]
    public async Task AutoResolve_Walks_Real_Case_Workflow_With_Configured_Reason_Code()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"selfmon_wf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var clock = new FakeClock(T0);
            var incidents = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                clock);
            var disk = new FakeDiskProbe { Worm = Worm(92) };
            var monitor = MonitorOver(incidents, clock, disk);

            await monitor.EvaluateAsync();
            var opened = Assert.Single(incidents.ListIncidents().Items);
            Assert.Equal("open", opened.Status);
            Assert.Equal(SelfMonitoringTaxonomy.Category, opened.Category);

            clock.Advance(TimeSpan.FromMinutes(1));
            disk.Worm = Worm(40);
            await monitor.EvaluateAsync();

            var closed = Assert.Single(incidents.ListIncidents().Items);
            Assert.Equal("resolved", closed.Status);
            Assert.Equal("remediated", closed.ResolutionReasonCode);
            Assert.Equal(SelfMonitoringTaxonomy.Category, closed.Category);
            Assert.Equal(["open->investigating", "investigating->resolved"],
                closed.TransitionHistory.Select(t => $"{t.FromStatus}->{t.ToStatus}").ToArray());
            Assert.Contains(closed.Notes, n => n.Content.StartsWith("Auto-resolved by self-monitoring", StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    /// <summary>Runs <see cref="BeforeRecovery"/> once, when the monitor first reaches for the case it is recovering.</summary>
    private sealed class InterleavingIncidents(IncidentManagementService inner) : IIncidentManagementService
    {
        public Action? BeforeRecovery { get; set; }

        private void Interleave()
        {
            var hook = BeforeRecovery;
            BeforeRecovery = null;
            hook?.Invoke();
        }

        public IncidentListResponse ListIncidents(string? statusFilter = null, string? assigneeFilter = null, string? tierFilter = null, string? slaFilter = null)
            => inner.ListIncidents(statusFilter, assigneeFilter, tierFilter, slaFilter);

        public SecurityIncidentDto? GetIncident(string incidentId)
        {
            var snapshot = inner.GetIncident(incidentId);
            Interleave();
            return snapshot;
        }

        public SecurityIncidentDto CreateIncident(CreateIncidentRequest request, string createdBy) => inner.CreateIncident(request, createdBy);
        public SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor, bool selfAssignOnly = false)
            => inner.UpdateIncident(incidentId, request, actor, selfAssignOnly);
        public SecurityIncidentDto? AssignIncident(string incidentId, AssignIncidentRequest request, string actor, bool selfAssignOnly = false)
            => inner.AssignIncident(incidentId, request, actor, selfAssignOnly);
        public SecurityIncidentDto? TransitionIncident(string incidentId, TransitionIncidentRequest request, string actor)
            => inner.TransitionIncident(incidentId, request, actor);
        public SecurityIncidentDto? AddNote(string incidentId, AddIncidentNoteRequest request, string actor) => inner.AddNote(incidentId, request, actor);

        public bool ResolveAutomatically(string incidentId, string? resolutionReasonCode, string note, string actor)
        {
            Interleave();
            return inner.ResolveAutomatically(incidentId, resolutionReasonCode, note, actor);
        }

        public IncidentSlaConfigDto GetSlaConfig() => inner.GetSlaConfig();
        public IncidentSlaConfigDto UpdateSlaConfig(UpdateIncidentSlaConfigRequest request, string actor) => inner.UpdateSlaConfig(request, actor);
        public Task<int> EvaluateSlaBreachesAsync(CancellationToken cancellationToken = default) => inner.EvaluateSlaBreachesAsync(cancellationToken);
        public bool DeleteIncident(string incidentId) => inner.DeleteIncident(incidentId);
    }

    [Fact]
    public async Task AutoResolve_DoesNotReopen_A_Case_An_Analyst_Closes_During_The_Recovery()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"selfmon_wf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var clock = new FakeClock(T0);
            var inner = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                clock);
            var incidents = new InterleavingIncidents(inner);
            var disk = new FakeDiskProbe { Worm = Worm(92) };
            var monitor = MonitorOver(incidents, clock, disk);

            await monitor.EvaluateAsync();
            string id = Assert.Single(inner.ListIncidents().Items).IncidentId;

            // The analyst closes the case while the monitor is recovering it.
            incidents.BeforeRecovery = () =>
            {
                inner.UpdateIncident(id, new UpdateIncidentRequest { Status = "investigating" }, "analyst1");
                inner.UpdateIncident(id, new UpdateIncidentRequest { Status = "false_positive", ResolutionReasonCode = "duplicate_case" }, "analyst1");
            };
            clock.Advance(TimeSpan.FromMinutes(1));
            disk.Worm = Worm(40);
            await monitor.EvaluateAsync();

            var after = inner.GetIncident(id)!;
            Assert.Equal("false_positive", after.Status);
            Assert.Equal("duplicate_case", after.ResolutionReasonCode);
            Assert.Equal("analyst1", after.ResolvedBy);
            Assert.DoesNotContain(after.TransitionHistory, t => t.Actor != "analyst1");
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task AutoResolve_Closes_A_Recovered_Case_Whose_Timeline_Is_Full()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"selfmon_wf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var clock = new FakeClock(T0);
            var incidents = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                clock);
            var disk = new FakeDiskProbe { Worm = Worm(92) };
            var monitor = MonitorOver(incidents, clock, disk);

            await monitor.EvaluateAsync();
            string id = Assert.Single(incidents.ListIncidents().Items).IncidentId;
            for (int i = 0; i < IncidentWorkflowRules.MaxNotesPerIncident; i++)
            {
                incidents.AddNote(id, new AddIncidentNoteRequest { Content = $"note {i}" }, "analyst1");
            }

            clock.Advance(TimeSpan.FromMinutes(1));
            disk.Worm = Worm(40);
            await monitor.EvaluateAsync();

            var closed = incidents.GetIncident(id)!;
            Assert.Equal("resolved", closed.Status);
            Assert.Equal(IncidentWorkflowRules.MaxNotesPerIncident, closed.Notes.Count);
            var resolvedStep = Assert.Single(closed.TransitionHistory, t => t.ToStatus == "resolved");
            Assert.StartsWith("Auto-resolved by self-monitoring", resolvedStep.Note, StringComparison.Ordinal);
            Assert.Throws<InvalidOperationException>(() =>
                incidents.AddNote(id, new AddIncidentNoteRequest { Content = "one too many" }, "analyst1"));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task AutoResolve_Uses_First_Configured_Code_And_Leaves_Analyst_Closed_Case_Alone()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"selfmon_wf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var clock = new FakeClock(T0);
            var incidents = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                clock);
            var current = incidents.GetSlaConfig();
            incidents.UpdateSlaConfig(new UpdateIncidentSlaConfigRequest
            {
                AtRiskThresholdPercent = current.AtRiskThresholdPercent,
                Targets = new Dictionary<string, IncidentSlaTargetDto>(current.Targets),
                ResolutionReasonCodes = ["condition_cleared", "duplicate_case"]
            }, "admin");
            var disk = new FakeDiskProbe { Worm = Worm(92) };
            var monitor = MonitorOver(incidents, clock, disk);

            // Case 1: picked up by an analyst (investigating) before the condition clears -> closed with the first configured code.
            await monitor.EvaluateAsync();
            var first = Assert.Single(incidents.ListIncidents().Items);
            incidents.UpdateIncident(first.IncidentId, new UpdateIncidentRequest { Status = "investigating" }, "analyst1");
            clock.Advance(TimeSpan.FromMinutes(1));
            disk.Worm = Worm(40);
            await monitor.EvaluateAsync();
            var firstClosed = incidents.GetIncident(first.IncidentId)!;
            Assert.Equal("resolved", firstClosed.Status);
            Assert.Equal("condition_cleared", firstClosed.ResolutionReasonCode);

            // Case 2: an analyst closes it first -> the monitor treats it as resolved and does not reopen or rewrite it.
            clock.Advance(TimeSpan.FromHours(1));
            disk.Worm = Worm(93);
            await monitor.EvaluateAsync();
            var second = Assert.Single(incidents.ListIncidents().Items, i => i.IncidentId != first.IncidentId);
            incidents.UpdateIncident(second.IncidentId, new UpdateIncidentRequest { Status = "investigating" }, "analyst1");
            incidents.UpdateIncident(second.IncidentId, new UpdateIncidentRequest { Status = "false_positive", ResolutionReasonCode = "duplicate_case" }, "analyst1");
            clock.Advance(TimeSpan.FromMinutes(1));
            disk.Worm = Worm(40);
            await monitor.EvaluateAsync();
            var secondAfter = incidents.GetIncident(second.IncidentId)!;
            Assert.Equal("false_positive", secondAfter.Status);
            Assert.Equal("duplicate_case", secondAfter.ResolutionReasonCode);
            Assert.DoesNotContain(secondAfter.Notes, n => n.Content.StartsWith("Auto-resolved", StringComparison.Ordinal));

            // A third breach opens a fresh case rather than reattaching to the analyst-closed one.
            clock.Advance(TimeSpan.FromHours(1));
            disk.Worm = Worm(94);
            await monitor.EvaluateAsync();
            Assert.Equal(3, incidents.ListIncidents().Items.Count);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
