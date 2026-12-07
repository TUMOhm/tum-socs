// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>SIEM self-defense: alert floods cannot bury distinct alerts, and silenced sensors raise tamper alerts.</summary>
public sealed class SiemSelfDefenseTests
{
    private sealed class Clock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Recorder : IAlertDispatcher
    {
        public List<AlertNotification> Delivered { get; } = new();
        public int Result { get; set; } = 1;
        public TaskCompletionSource<AlertNotification> FirstSummary { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            lock (Delivered)
            {
                Delivered.Add(alert);
            }

            if (alert.StandardAction == "ALERT_STORM_SUMMARY")
            {
                FirstSummary.TrySetResult(alert);
            }

            return Task.FromResult(Result);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class StubFleet(List<AgentSummaryDto> agents) : IAgentFleetService
    {
        public List<AgentSummaryDto> Agents { get; } = agents;
        public AgentFleetSummaryResponse GetFleetSummary() => new() { Agents = Agents, TotalAgents = Agents.Count };
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
    }

    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 2, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Under_A_10x_Decoy_Flood_Distinct_High_Severity_Alerts_Are_All_Delivered_And_The_Flood_Is_Summarized()
    {
        var clock = new Clock(T0);
        var inner = new Recorder();
        var shield = new AlertStormShield(inner, clock);

        // 10x flood: 100 identical low-severity decoys, with 10 distinct high-severity auth/containment alerts interleaved.
        int highSent = 0;
        for (int i = 0; i < 100; i++)
        {
            await shield.DispatchAlertAsync(new AlertNotification { Title = "Noisy HTTP 404", ClientIp = "203.0.113.200", SeverityBand = RiskSeverityBand.Low });
            if (i % 10 == 0)
            {
                await shield.DispatchAlertAsync(new AlertNotification { Title = $"Brute force on admin #{highSent}", ClientIp = "198.51.100.9", SeverityBand = RiskSeverityBand.High });
                highSent++;
            }

            clock.Now = clock.Now.AddMilliseconds(100);
        }

        Assert.Equal(10, inner.Delivered.Count(a => a.SeverityBand == RiskSeverityBand.High && a.Title.StartsWith("Brute force", StringComparison.Ordinal)));
        Assert.Equal(AlertStormShield.BurstPerWindow, inner.Delivered.Count(a => a.Title == "Noisy HTTP 404"));
        Assert.Equal(100 - AlertStormShield.BurstPerWindow, shield.TotalSuppressed);

        // After the window the collapsed flood is reported once, with its count.
        clock.Now = clock.Now.Add(AlertStormShield.Window);
        await shield.FlushExpired();
        var summary = Assert.Single(inner.Delivered, a => a.StandardAction == "ALERT_STORM_SUMMARY");
        Assert.Contains("95 more 'Noisy HTTP 404'", summary.Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Sensor_That_Stops_Heartbeating_Raises_One_Tamper_Alert_Per_Silence_Episode()
    {
        var clock = new Clock(T0);
        var alerts = new Recorder();
        var fleet = new StubFleet(
        [
            new() { AgentId = "agt-web", Hostname = "web-01", IpAddress = "10.0.1.5", LastHeartbeatUtc = T0.AddMinutes(-1) },
            new() { AgentId = "agt-new", Hostname = "new-01", LastHeartbeatUtc = null },   // never reported: not silenced
        ]);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:SelfDefense:SensorSilenceMinutes"] = "10" }).Build();
        var monitor = new SensorSilenceMonitor(fleet, alerts, config, NullLogger<SensorSilenceMonitor>.Instance, clock);

        Assert.Empty(await monitor.CheckAsync());                           // healthy

        clock.Now = T0.AddMinutes(12);                                       // 13 min since last heartbeat
        var silent = Assert.Single(await monitor.CheckAsync());
        Assert.Equal("agt-web", silent.AgentId);
        var alert = Assert.Single(alerts.Delivered);
        Assert.Equal("SENSOR_SILENT", alert.StandardAction);
        Assert.Equal(RiskSeverityBand.High, alert.SeverityBand);
        Assert.Equal("10.0.1.5", alert.ClientIp);

        clock.Now = T0.AddMinutes(30);
        Assert.Empty(await monitor.CheckAsync());                           // same episode: no repeat
        Assert.Single(alerts.Delivered);

        fleet.Agents[0] = fleet.Agents[0] with { LastHeartbeatUtc = T0.AddMinutes(31) };   // back online
        clock.Now = T0.AddMinutes(32);
        Assert.Empty(await monitor.CheckAsync());

        clock.Now = T0.AddMinutes(45);                                       // silent again: a new episode
        Assert.Single(await monitor.CheckAsync());
        Assert.Equal(2, alerts.Delivered.Count);
    }

    [Fact]
    public async Task The_Shield_Returns_Only_The_Supplied_Alerts_Delivery_Not_The_Summaries()
    {
        var clock = new Clock(T0);
        var inner = new Recorder();
        var shield = new AlertStormShield(inner, clock);
        for (int i = 0; i < AlertStormShield.BurstPerWindow + 2; i++)
        {
            await shield.DispatchAlertAsync(new AlertNotification { Title = "Noisy", ClientIp = "203.0.113.1" });
        }

        clock.Now = T0 + AlertStormShield.Window;
        int delivered = await shield.DispatchAlertAsync(new AlertNotification { Title = "Distinct", ClientIp = "198.51.100.1" });

        Assert.Equal(1, delivered);                                          // the summary went out too, but is not counted
        Assert.Contains(inner.Delivered, a => a.StandardAction == "ALERT_STORM_SUMMARY");
    }

    [Fact]
    public async Task A_Silence_Alert_That_Reached_No_Channel_Is_Retried_Then_Given_Up_After_The_Attempt_Cap()
    {
        var clock = new Clock(T0);
        var alerts = new Recorder { Result = 0 };                            // e.g. the webhook is down
        var fleet = new StubFleet([new() { AgentId = "agt-db", Hostname = "db-01", LastHeartbeatUtc = T0 }]);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:SelfDefense:SensorSilenceMinutes"] = "10" }).Build();
        var monitor = new SensorSilenceMonitor(fleet, alerts, config, NullLogger<SensorSilenceMonitor>.Instance, clock);

        clock.Now = T0.AddMinutes(11);
        await monitor.CheckAsync();
        alerts.Result = 1;                                                   // webhook recovers
        clock.Now = T0.AddMinutes(12);
        await monitor.CheckAsync();
        clock.Now = T0.AddMinutes(13);
        await monitor.CheckAsync();
        Assert.Equal(2, alerts.Delivered.Count);                             // retried once, then closed by the 2xx
        Assert.Contains("agt-db", alerts.Delivered[0].Title, StringComparison.Ordinal);

        fleet.Agents[0] = fleet.Agents[0] with { LastHeartbeatUtc = T0.AddMinutes(14) };
        alerts.Result = 0;                                                   // no channel ever accepts
        for (int m = 30; m < 40; m++)
        {
            clock.Now = T0.AddMinutes(m);
            await monitor.CheckAsync();
        }

        Assert.Equal(2 + SensorSilenceMonitor.MaxDeliveryAttempts, alerts.Delivered.Count);
    }

    [Fact]
    public async Task The_Flusher_Sends_A_Held_Back_Summary_After_The_Flood_Stops()
    {
        var clock = new Clock(T0);
        var inner = new Recorder();
        var shield = new AlertStormShield(inner, clock);
        for (int i = 0; i < AlertStormShield.BurstPerWindow + 2; i++)
        {
            await shield.DispatchAlertAsync(new AlertNotification { Title = "Noisy", ClientIp = "203.0.113.1" });
        }

        clock.Now = T0 + AlertStormShield.Window;                            // the flood stopped; no further alert arrives
        var flusher = new AlertStormFlusher(shield, NullLogger<AlertStormFlusher>.Instance, TimeSpan.FromMilliseconds(20));
        await flusher.StartAsync(CancellationToken.None);
        AlertNotification summary;
        try
        {
            summary = await inner.FirstSummary.Task.WaitAsync(TimeSpan.FromSeconds(5));   // signalled by the writer: no shared enumeration
        }
        finally
        {
            await flusher.StopAsync(CancellationToken.None);
        }

        Assert.Contains("2 more", summary.Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Retry_State_Of_A_Deleted_Agent_Is_Dropped()
    {
        var clock = new Clock(T0);
        var alerts = new Recorder { Result = 0 };
        var agent = new AgentSummaryDto { AgentId = "agt-tmp", Hostname = "tmp-01", LastHeartbeatUtc = T0 };
        var fleet = new StubFleet([agent]);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:SelfDefense:SensorSilenceMinutes"] = "10" }).Build();
        var monitor = new SensorSilenceMonitor(fleet, alerts, config, NullLogger<SensorSilenceMonitor>.Instance, clock);

        clock.Now = T0.AddMinutes(11);
        await monitor.CheckAsync();                                          // attempt 1
        clock.Now = T0.AddMinutes(12);
        await monitor.CheckAsync();                                          // attempt 2
        fleet.Agents.Clear();                                                // deleted mid-retry
        await monitor.CheckAsync();
        fleet.Agents.Add(agent);                                             // re-enrolled with the same id
        for (int m = 13; m < 20; m++)
        {
            clock.Now = T0.AddMinutes(m);
            await monitor.CheckAsync();
        }

        // Without the cleanup the stale count (2) would allow just one more attempt.
        Assert.Equal(2 + SensorSilenceMonitor.MaxDeliveryAttempts, alerts.Delivered.Count);
    }

    [Fact]
    public async Task A_Summary_That_Reached_No_Channel_Is_Retried_A_Bounded_Number_Of_Times()
    {
        var clock = new Clock(T0);
        var inner = new Recorder { Result = 0 };                             // every channel failing
        var shield = new AlertStormShield(inner, clock);
        for (int i = 0; i < AlertStormShield.BurstPerWindow + 1; i++)
        {
            await shield.DispatchAlertAsync(new AlertNotification { Title = "Noisy", ClientIp = "203.0.113.1" });
        }

        clock.Now = T0 + AlertStormShield.Window;
        for (int i = 0; i < 6; i++)
        {
            await shield.FlushExpired();
        }

        Assert.Equal(AlertStormShield.MaxSummaryAttempts, inner.Delivered.Count(a => a.StandardAction == "ALERT_STORM_SUMMARY"));

        // Once a channel accepts it, a summary is not replayed.
        inner.Result = 1;
        for (int i = 0; i < AlertStormShield.BurstPerWindow + 1; i++)
        {
            await shield.DispatchAlertAsync(new AlertNotification { Title = "Noisy-2", ClientIp = "203.0.113.2" });
        }

        clock.Now = T0 + 2 * AlertStormShield.Window;
        await shield.FlushExpired();
        await shield.FlushExpired();
        Assert.Equal(1, inner.Delivered.Count(a => a.Title.Contains("Noisy-2", StringComparison.Ordinal) && a.StandardAction == "ALERT_STORM_SUMMARY"));
    }

    private sealed class CancelOnFirstSummary : IAlertDispatcher
    {
        public List<AlertNotification> Delivered { get; } = new();
        public bool CancelNext { get; set; } = true;
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            if (alert.StandardAction == "ALERT_STORM_SUMMARY" && CancelNext)
            {
                CancelNext = false;
                throw new OperationCanceledException();
            }

            Delivered.Add(alert);
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task A_Canceled_Send_Keeps_The_Summaries_It_Never_Attempted()
    {
        var clock = new Clock(T0);
        var inner = new CancelOnFirstSummary();
        var shield = new AlertStormShield(inner, clock);
        foreach (string title in new[] { "Storm-A", "Storm-B", "Storm-C" })
        {
            for (int i = 0; i < AlertStormShield.BurstPerWindow + 1; i++)
            {
                await shield.DispatchAlertAsync(new AlertNotification { Title = title, ClientIp = "203.0.113.9" });
            }
        }

        clock.Now = T0 + AlertStormShield.Window;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => shield.FlushExpired());
        await shield.FlushExpired();

        // The interrupted summary (A) is not replayed; B and C, never attempted, still go out.
        var summaries = inner.Delivered.Where(a => a.StandardAction == "ALERT_STORM_SUMMARY").Select(a => a.Title).ToList();
        Assert.Equal(2, summaries.Count);
        Assert.Contains(summaries, t => t.Contains("Storm-B", StringComparison.Ordinal));
        Assert.Contains(summaries, t => t.Contains("Storm-C", StringComparison.Ordinal));
    }
}
