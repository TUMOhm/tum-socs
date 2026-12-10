// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Operations.NetFlow;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests.Operations;

public class NetFlowListenerServiceTests
{
    private static int GetFreeUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }

    private static (NetFlowListenerService Service, StubPipeline Pipeline) CreateService(
        Action<NetFlowListenerOptions>? configure = null,
        bool tenancyEnabled = false,
        StubPipeline? customPipeline = null,
        IConfiguration? configuration = null)
    {
        var options = new NetFlowListenerOptions { BindAddress = "127.0.0.1", UdpPort = GetFreeUdpPort() };
        configure?.Invoke(options);

        var pipeline = customPipeline ?? new StubPipeline();
        var services = new ServiceCollection();
        services.AddScoped<IEventIngestionPipeline>(_ => pipeline);
        var provider = services.BuildServiceProvider();

        var config = configuration ?? new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:Tenancy:Enabled"] = tenancyEnabled ? "true" : "false"
            })
            .Build();

        var service = new NetFlowListenerService(
            Options.Create(options),
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<NetFlowListenerService>.Instance,
            configuration: config);

        return (service, pipeline);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 5000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.True(condition(), $"Condition was not met within {timeoutMs}ms.");
    }

    [Fact]
    public async Task Real_Udp_Send_Ingests_V5_And_V9_Flows()
    {
        var (service, pipeline) = CreateService();
        await service.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var v5 = NetFlowTestPackets.BuildV5Packet(
                1_700_000_000,
                ("10.0.1.1", "10.0.2.2", 1234, 443, 6, 0x10, 5, 500));

            var v9 = NetFlowTestPackets.BuildV9Packet(
                1_700_000_100,
                1,
                NetFlowTestPackets.BuildV9StandardFlowSet(256),
                NetFlowTestPackets.BuildSet(256, NetFlowTestPackets.BuildStandardDataRecord("10.0.3.3", "10.0.4.4", 5555, 80, 6, 1024, 3)));

            await udp.SendAsync(v5, v5.Length, service.UdpEndpoint!);
            await udp.SendAsync(v9, v9.Length, service.UdpEndpoint!);

            await WaitUntilAsync(() => service.IngestedFlows == 2);
            Assert.Equal(2, pipeline.Entries.Count);
            Assert.Equal("NETFLOW.V5.FLOW", pipeline.Entries[0].EventName);
            Assert.Equal("NETFLOW.V9.FLOW", pipeline.Entries[1].EventName);
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Queue_Full_Drops_Excess_Packets_And_Shutdown_Drains_Queued_Packets()
    {
        var (service, pipeline) = CreateService(o => o.QueueCapacity = 1);
        pipeline.Block();
        await service.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var pkt = NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.0.0.1", "10.0.0.2", 100, 200, 6, 0, 1, 64));

            for (int i = 0; i < 40; i++)
            {
                await udp.SendAsync(pkt, pkt.Length, service.UdpEndpoint!);
            }

            await WaitUntilAsync(() => service.DroppedPackets > 0);
            Assert.True(service.DroppedPackets > 0);

            var stopping = service.StopAsync(CancellationToken.None);
            pipeline.Unblock();
            await stopping;

            Assert.True(service.IngestedFlows >= 1);
            Assert.Equal(0, service.AbortedOnShutdown);
            Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
        }
        finally
        {
            pipeline.Unblock();
        }
    }

    [Fact]
    public async Task MaxQueueBytes_Enforced_On_First_Datagram_And_MalformedPackets_Incremented()
    {
        // 72-byte v5 packet exceeds MaxQueueBytes = 32 even on an empty queue
        var (byteLimited, _) = CreateService(o => o.MaxQueueBytes = 32);
        await byteLimited.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var v5 = NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.0.0.1", "10.0.0.2", 1, 2, 6, 0, 1, 64));
            await udp.SendAsync(v5, v5.Length, byteLimited.UdpEndpoint!);

            await WaitUntilAsync(() => byteLimited.DroppedPackets == 1);
            Assert.Equal(0, byteLimited.IngestedFlows);
        }
        finally
        {
            await byteLimited.StopAsync(CancellationToken.None);
        }

        // Bad datagram increments MalformedPackets
        var (malformedSvc, _) = CreateService();
        await malformedSvc.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            byte[] bad = [0x00, 0x63, 0x00, 0x01]; // unsupported version 99
            await udp.SendAsync(bad, bad.Length, malformedSvc.UdpEndpoint!);

            await WaitUntilAsync(() => malformedSvc.MalformedPackets == 1);
            Assert.Equal(0, malformedSvc.IngestedFlows);
        }
        finally
        {
            await malformedSvc.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void IPv6_Tenant_Source_Binds_And_Routes()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "true",
            ["Siem:NetFlow:TenantSources:0:Cidr"] = "2001:db8::/32",
            ["Siem:NetFlow:TenantSources:0:TenantId"] = "acme"
        }).Build();
        var (service, _) = CreateService(o => config.GetSection("Siem:NetFlow").Bind(o), configuration: config);
        using (service)
        {
            Assert.Equal("acme", service.TenantFor(IPAddress.Parse("2001:db8::1234")));
        }
    }

    [Fact]
    public void Legacy_Cidr_Keys_Cannot_Silently_Fall_Back_To_Default_Tenant()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "true",
            ["Siem:NetFlow:TenantSources:127.0.0.0/8"] = "acme"
        }).Build();
        Assert.Throws<InvalidOperationException>(() =>
            CreateService(o => config.GetSection("Siem:NetFlow").Bind(o), configuration: config));
    }

    [Fact]
    public async Task MultiTenant_Cidr_Mapping_Respects_Tenancy_Flag()
    {
        // Non-default tenant fails startup when tenancy is disabled
        Assert.Throws<InvalidOperationException>(() => CreateService(
            o => o.TenantSources = [new() { Cidr = "127.0.0.0/8", TenantId = "acme" }],
            tenancyEnabled: false));

        // Tenancy enabled maps most-specific CIDR and ingests under that tenant scope
        var (service, pipeline) = CreateService(
            o => o.TenantSources = [new() { Cidr = "127.0.0.0/8", TenantId = "acme" }, new() { Cidr = "127.0.0.2/32", TenantId = "beta" }],
            tenancyEnabled: true);

        Assert.Equal("acme", service.TenantFor(IPAddress.Parse("127.0.0.1")));
        Assert.Equal("beta", service.TenantFor(IPAddress.Parse("127.0.0.2")));
        Assert.Equal("default", service.TenantFor(IPAddress.Parse("198.51.100.1")));

        await service.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var pkt = NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.1.0.1", "10.1.0.2", 10, 20, 6, 0, 1, 64));
            await udp.SendAsync(pkt, pkt.Length, service.UdpEndpoint!);

            await WaitUntilAsync(() => service.IngestedFlows == 1);
            Assert.Equal(["acme"], pipeline.Tenants);
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Consumer_Recoverable_Error_Increments_FailedSeals_While_Fatal_Error_Faults_Service()
    {
        // Recoverable per-item pre-seal error
        var recoverablePipeline = new StubPipeline { ReturnPreSealError = true };
        var (recoverableSvc, _) = CreateService(customPipeline: recoverablePipeline);
        await recoverableSvc.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var pkt = NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.0.0.1", "10.0.0.2", 1, 2, 6, 0, 1, 64));
            await udp.SendAsync(pkt, pkt.Length, recoverableSvc.UdpEndpoint!);

            await WaitUntilAsync(() => recoverableSvc.FailedSeals == 1);
            Assert.Equal(0, recoverableSvc.IngestedFlows);
            Assert.False(recoverableSvc.ExecuteTask!.IsFaulted);
        }
        finally
        {
            await recoverableSvc.StopAsync(CancellationToken.None);
        }

        // Fatal unhandled exception from pipeline propagates out of ExecuteTask
        var fatalPipeline = new StubPipeline { ThrowFatalException = true };
        var (fatalSvc, _) = CreateService(customPipeline: fatalPipeline);
        await fatalSvc.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var pkt = NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.0.0.1", "10.0.0.2", 1, 2, 6, 0, 1, 64));
            await udp.SendAsync(pkt, pkt.Length, fatalSvc.UdpEndpoint!);

            await WaitUntilAsync(() => fatalSvc.ExecuteTask!.IsFaulted);
            await Assert.ThrowsAsync<InvalidOperationException>(() => fatalSvc.ExecuteTask!);
        }
        finally
        {
            await fatalSvc.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void Expanded_Tenant_Run_Splits_At_Pipeline_Limit()
    {
        var runs = NetFlowListenerService.TenantRuns(100_003, i => i == 100_002 ? "beta" : "acme");
        Assert.Equal([100_000, 2, 1], runs.Select(r => r.Indexes.Count));
        Assert.Equal(Enumerable.Range(0, 100_003), runs.SelectMany(r => r.Indexes));
    }

    [Fact]
    public async Task Failed_Resume_Retries_In_Order_Without_Appending_Again()
    {
        var pipeline = new StubPipeline { DeferSealed = true };
        var (service, _) = CreateService(customPipeline: pipeline);
        await service.StartAsync(CancellationToken.None);
        try
        {
            using var udp = new UdpClient();
            var packet = NetFlowTestPackets.BuildV5Packet(1,
                ("10.0.0.1", "10.0.0.3", 1, 2, 6, 0, 1, 10),
                ("10.0.0.2", "10.0.0.3", 1, 2, 6, 0, 1, 20));
            await udp.SendAsync(packet, packet.Length, service.UdpEndpoint!);
            await WaitUntilAsync(() => service.IngestedFlows == 2);
            Assert.Equal(["10.0.0.1", "10.0.0.1", "10.0.0.2"], pipeline.Resumes.ToArray());
            Assert.Equal(2, pipeline.Entries.Count);
            Assert.Equal(0, service.UnprocessedSealedMessages);
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Disabled_Listener_Stops_Cleanly()
    {
        var (service, _) = CreateService(o => o.UdpPort = null);
        await service.StartAsync(CancellationToken.None);

        Assert.Null(service.UdpEndpoint);
        await service.StopAsync(CancellationToken.None);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    private sealed class StubPipeline : IEventIngestionPipeline
    {
        private readonly ConcurrentQueue<TumLogEntry> _entries = new();
        private readonly ConcurrentQueue<string> _tenants = new();
        private volatile TaskCompletionSource _gate = CreateCompletedGate();

        public bool DeferSealed { get; init; }
        public ConcurrentQueue<string> Resumes { get; } = new();

        public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
        {
            Resumes.Enqueue(raw.ClientIp!);
            if (Resumes.Count == 1) throw new InvalidOperationException("Temporary post-seal failure");
            return Task.FromResult(new IngestLogResponse { LogId = sealedEntry.LogId });
        }

        public bool ReturnPreSealError { get; init; }
        public bool ThrowFatalException { get; init; }
        public IReadOnlyList<TumLogEntry> Entries => _entries.ToList();
        public IReadOnlyList<string> Tenants => _tenants.ToList();

        public void Block() => _gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Unblock() => _gate.TrySetResult();

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(
            IReadOnlyList<TumLogEntry> entries,
            CancellationToken cancellationToken = default)
        {
            await _gate.Task.WaitAsync(cancellationToken);

            if (ThrowFatalException)
            {
                throw new InvalidOperationException("Fatal ingestion pipeline failure.");
            }

            string tenant = TenantScope.Current ?? "default";
            var results = new List<IngestBatchResult>(entries.Count);
            foreach (var entry in entries)
            {
                _tenants.Enqueue(tenant);
                _entries.Enqueue(entry);
                results.Add(DeferSealed
                    ? new IngestBatchResult(null, new InvalidOperationException("Deferred")) { SealedEntry = entry }
                    : ReturnPreSealError
                    ? new IngestBatchResult(null, new InvalidOperationException("Pre-seal failure"))
                    : new IngestBatchResult(new IngestLogResponse { LogId = entry.LogId }, null));
            }

            return results;
        }

        private static TaskCompletionSource CreateCompletedGate()
        {
            var tcs = new TaskCompletionSource();
            tcs.SetResult();
            return tcs;
        }
    }
}
