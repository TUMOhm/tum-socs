// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests.Operations;

public sealed class SnmpTrapListenerServiceTests
{
    [Fact]
    public void DependencyInjection_Registers_SnmpTrapListenerService_Only_When_Enabled()
    {
        var disabledConfig = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>()).Build();
        var disabledServices = new ServiceCollection();
        disabledServices.AddSiemInfrastructureLayer(disabledConfig, new SiemServerOptions
        {
            StorageDirectory = Path.Combine(Path.GetTempPath(), "tum-snmp-di-off-" + Guid.NewGuid().ToString("N"))
        });
        using var disabledProvider = disabledServices.BuildServiceProvider();
        Assert.Null(disabledProvider.GetService<SnmpTrapListenerService>());

        var enabledConfig = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:SnmpTrap:UdpPort"] = "0",
            ["Siem:SnmpTrap:BindAddress"] = "127.0.0.1"
        }).Build();
        var enabledServices = new ServiceCollection();
        enabledServices.AddSingleton<IConfiguration>(enabledConfig);
        enabledServices.AddLogging();
        enabledServices.AddSiemInfrastructureLayer(enabledConfig, new SiemServerOptions
        {
            StorageDirectory = Path.Combine(Path.GetTempPath(), "tum-snmp-di-on-" + Guid.NewGuid().ToString("N"))
        });
        using var enabledProvider = enabledServices.BuildServiceProvider();
        Assert.NotNull(enabledProvider.GetService<SnmpTrapListenerService>());
        Assert.Contains(enabledProvider.GetServices<IHostedService>(), s => s is SnmpTrapListenerService);
    }

    [Fact]
    public async Task Ephemeral_Udp_Send_Ingests_Into_Worm_Ledger_And_Rejects_Unauthorized()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum-snmp-worm-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:SnmpTrap:UdpPort"] = "0",
                ["Siem:SnmpTrap:BindAddress"] = "127.0.0.1",
                ["Siem:SnmpTrap:AllowedCommunities:0"] = "trap-secret"
            }).Build();

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSiemInfrastructureLayer(config, new SiemServerOptions
            {
                StorageDirectory = tempDir,
                EnableAutoPiiMasking = false,
                EnableThreatDetection = false
            });

            await using var provider = services.BuildServiceProvider();
            var listener = provider.GetRequiredService<SnmpTrapListenerService>();
            var ledger = provider.GetRequiredService<ITamperProofLogStorage>();

            await listener.StartAsync(CancellationToken.None);
            try
            {
                Assert.NotNull(listener.UdpEndpoint);
                using var udp = new UdpClient();

                byte[] unauthorized = BuildV2cTrap("wrong-comm", "1.3.6.1.6.3.1.1.5.1");
                await udp.SendAsync(unauthorized, listener.UdpEndpoint!);

                byte[] valid = BuildV2cTrap("trap-secret", "1.3.6.1.4.1.8072.2.3.0.1");
                await udp.SendAsync(valid, listener.UdpEndpoint!);

                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (DateTime.UtcNow < deadline && (listener.IngestedMessages < 1 || listener.RejectedMessages < 1))
                {
                    await Task.Delay(25);
                }

                Assert.Equal(1, listener.IngestedMessages);
                Assert.Equal(1, listener.RejectedMessages);
                Assert.Equal(0, listener.DroppedMessages);
                Assert.Equal(0, listener.FailedSeals);

                var entries = await ledger.GetRecentEntriesAsync(10);
                var trap = Assert.Single(entries);
                Assert.Equal("SNMP.TRAP", trap.EventName);
                Assert.Equal("1.3.6.1.4.1.8072.2.3.0.1", trap.Attributes!["snmp_trap_oid"]);
                Assert.DoesNotContain("trap-secret", trap.PayloadSanitized, StringComparison.Ordinal);
            }
            finally
            {
                await listener.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void TenantSources_Routes_Most_Specific_Cidr_And_Validates_Startup()
    {
        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            TenantSources =
            {
                new SnmpTenantSource { Cidr = "10.20.0.0/16", TenantId = "tenant-a" },
                new SnmpTenantSource { Cidr = "10.20.30.0/24", TenantId = "tenant-b" }
            }
        });

        using var listener = new SnmpTrapListenerService(opts, new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), NullLogger<SnmpTrapListenerService>.Instance);

        Assert.Equal("tenant-b", listener.TenantFor(IPAddress.Parse("10.20.30.5")));
        Assert.Equal("tenant-a", listener.TenantFor(IPAddress.Parse("10.20.31.5")));
        Assert.Equal(TenantIds.Default, listener.TenantFor(IPAddress.Parse("192.168.1.1")));

        var badCidr = Options.Create(new SnmpTrapListenerOptions
        {
            TenantSources = { new SnmpTenantSource { Cidr = "not-a-cidr", TenantId = "tenant-a" } }
        });
        Assert.Throws<InvalidOperationException>(() =>
            new SnmpTrapListenerService(badCidr, new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), NullLogger<SnmpTrapListenerService>.Instance));
    }

    [Fact]
    public async Task QueueFull_Drops_Excess_Datagrams_And_Shutdown_Drains_Queued()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ingested = new ConcurrentBag<(string? Tenant, TumLogEntry Entry)>();
        var pipeline = new BlockingTestPipeline(gate.Task, ingested, firstEntered);

        var services = new ServiceCollection();
        services.AddSingleton<IEventIngestionPipeline>(pipeline);
        await using var provider = services.BuildServiceProvider();

        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            QueueCapacity = 2,
            MaxQueueBytes = 4096,
            AllowAnyCommunity = true
        });

        using var listener = new SnmpTrapListenerService(opts, provider.GetRequiredService<IServiceScopeFactory>(), NullLogger<SnmpTrapListenerService>.Instance);
        await listener.StartAsync(CancellationToken.None);

        using var udp = new UdpClient();
        byte[] packet = BuildV2cTrap("public", "1.3.6.1.6.3.1.1.5.1");

        // Send 1st datagram and wait until the consumer is blocked inside the first pipeline call.
        await udp.SendAsync(packet, listener.UdpEndpoint!);
        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // While blocked, send 2 packets to fill QueueCapacity=2 and 1 packet to confirm overflow (no extra socket-buffer backlog).
        for (int i = 0; i < 3; i++)
        {
            await udp.SendAsync(packet, listener.UdpEndpoint!);
        }

        var dropDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < dropDeadline && listener.DroppedMessages == 0)
        {
            await Task.Delay(20);
        }
        Assert.Equal(1, listener.DroppedMessages);

        // Unblock pipeline and verify clean shutdown drains all 3 known datagrams (1 in-flight + 2 queued).
        gate.TrySetResult();
        await listener.StopAsync(CancellationToken.None);

        Assert.Equal(3, listener.IngestedMessages);
        Assert.Equal(3, ingested.Count);
        Assert.Equal(0, listener.AbortedOnShutdown);
    }

    [Fact]
    public void TenantSources_Rejects_NonDefault_Tenant_When_Server_Tenancy_Disabled()
    {
        using var provider = new ServiceCollection().BuildServiceProvider();
        var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();

        var nonDefaultOpts = Options.Create(new SnmpTrapListenerOptions
        {
            TenantSources = { new SnmpTenantSource { Cidr = "10.20.0.0/16", TenantId = "tenant-a" } }
        });

        var tenancyOff = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "false"
        }).Build();

        Assert.Throws<InvalidOperationException>(() =>
            new SnmpTrapListenerService(nonDefaultOpts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance, tenancyOff));

        var tenancyOn = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "true"
        }).Build();

        using var enabledListener = new SnmpTrapListenerService(nonDefaultOpts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance, tenancyOn);
        Assert.Equal("tenant-a", enabledListener.TenantFor(IPAddress.Parse("10.20.1.5")));

        var defaultOnlyOpts = Options.Create(new SnmpTrapListenerOptions
        {
            TenantSources = { new SnmpTenantSource { Cidr = "10.20.0.0/16", TenantId = TenantIds.Default } }
        });
        using var defaultListener = new SnmpTrapListenerService(defaultOnlyOpts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance, tenancyOff);
        Assert.Equal(TenantIds.Default, defaultListener.TenantFor(IPAddress.Parse("10.20.1.5")));
    }

    [Fact]
    public async Task MaxQueueBytes_Enforced_On_First_Datagram_And_Allows_Exact_Fit()
    {
        byte[] packet = BuildV2cTrap("public", "1.3.6.1.6.3.1.1.5.1");
        var services = new ServiceCollection();
        var ingested = new ConcurrentBag<(string? Tenant, TumLogEntry Entry)>();
        services.AddSingleton<IEventIngestionPipeline>(new BlockingTestPipeline(Task.CompletedTask, ingested));
        await using var provider = services.BuildServiceProvider();
        var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();

        // 1. Reject first datagram when packet.Length > MaxQueueBytes.
        var tooSmallOpts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            MaxQueueBytes = packet.Length - 1,
            AllowAnyCommunity = true
        });
        using (var listener = new SnmpTrapListenerService(tooSmallOpts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance))
        {
            await listener.StartAsync(CancellationToken.None);
            using var udp = new UdpClient();
            await udp.SendAsync(packet, listener.UdpEndpoint!);

            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && listener.DroppedMessages == 0)
            {
                await Task.Delay(20);
            }

            await listener.StopAsync(CancellationToken.None);
            Assert.True(listener.DroppedMessages >= 1);
            Assert.Equal(0, listener.IngestedMessages);
        }

        // 2. Allow first datagram when packet.Length == MaxQueueBytes.
        var exactOpts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            MaxQueueBytes = packet.Length,
            AllowAnyCommunity = true
        });
        using (var listener = new SnmpTrapListenerService(exactOpts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance))
        {
            await listener.StartAsync(CancellationToken.None);
            using var udp = new UdpClient();
            await udp.SendAsync(packet, listener.UdpEndpoint!);

            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && listener.IngestedMessages == 0)
            {
                await Task.Delay(20);
            }

            await listener.StopAsync(CancellationToken.None);
            Assert.Equal(1, listener.IngestedMessages);
            Assert.Equal(0, listener.DroppedMessages);
        }
    }

    [Fact]
    public async Task Consumer_Recoverable_Batch_Error_Increments_FailedSeals_And_Continues()
    {
        var pipeline = new ThrowOnceThenSucceedPipeline();
        var services = new ServiceCollection();
        services.AddSingleton<IEventIngestionPipeline>(pipeline);
        await using var provider = services.BuildServiceProvider();

        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            AllowAnyCommunity = true
        });

        using var listener = new SnmpTrapListenerService(opts, provider.GetRequiredService<IServiceScopeFactory>(), NullLogger<SnmpTrapListenerService>.Instance);
        await listener.StartAsync(CancellationToken.None);
        using var udp = new UdpClient();
        byte[] packet = BuildV2cTrap("public", "1.3.6.1.6.3.1.1.5.1");

        await udp.SendAsync(packet, listener.UdpEndpoint!);
        var firstDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < firstDeadline && listener.FailedSeals == 0)
        {
            await Task.Delay(20);
        }
        Assert.Equal(1, listener.FailedSeals);

        // Second datagram must still be processed after the transient batch exception.
        await udp.SendAsync(packet, listener.UdpEndpoint!);
        var secondDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < secondDeadline && listener.IngestedMessages == 0)
        {
            await Task.Delay(20);
        }

        await listener.StopAsync(CancellationToken.None);
        Assert.Equal(1, listener.IngestedMessages);
        Assert.Equal(1, listener.FailedSeals);
    }

    [Fact]
    public async Task Consumer_Fatal_Exit_Stops_Receiver_And_Propagates_To_Host()
    {
        var scopeFactory = new FaultingScopeFactory();
        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            AllowAnyCommunity = true
        });

        using var listener = new SnmpTrapListenerService(opts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance);
        await listener.StartAsync(CancellationToken.None);
        using var udp = new UdpClient();
        await udp.SendAsync(BuildV2cTrap("public", "1.3.6.1.6.3.1.1.5.1"), listener.UdpEndpoint!);

        var executeTask = listener.ExecuteTask;
        Assert.NotNull(executeTask);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await executeTask!.WaitAsync(TimeSpan.FromSeconds(5)));

        await listener.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task PreSeal_Shutdown_Cancellation_Counts_As_AbortedOnShutdown()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pipeline = new PreSealCancelPipeline(entered);
        var services = new ServiceCollection();
        services.AddSingleton<IEventIngestionPipeline>(pipeline);
        await using var provider = services.BuildServiceProvider();

        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            AllowAnyCommunity = true
        });

        using var listener = new SnmpTrapListenerService(opts, provider.GetRequiredService<IServiceScopeFactory>(), NullLogger<SnmpTrapListenerService>.Instance);
        await listener.StartAsync(CancellationToken.None);
        using var udp = new UdpClient();
        await udp.SendAsync(BuildV2cTrap("public", "1.3.6.1.6.3.1.1.5.1"), listener.UdpEndpoint!);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await listener.StopAsync(CancellationToken.None);

        // ExecuteAsync may return on ShutdownDrainTimeout while ConsumeAsync's post-cancel continuation finishes.
        var abortDeadline = DateTime.UtcNow.AddSeconds(2);
        while (DateTime.UtcNow < abortDeadline && listener.AbortedOnShutdown == 0)
        {
            await Task.Delay(20);
        }

        Assert.Equal(1, listener.AbortedOnShutdown);
        Assert.Equal(0, listener.FailedSeals);
        Assert.Equal(0, listener.IngestedMessages);
    }

    [Fact]
    public async Task Disabled_Listener_Without_UdpPort_Does_Not_Bind_And_Stops_Cleanly()
    {
        var opts = Options.Create(new SnmpTrapListenerOptions { UdpPort = null });
        Assert.False(opts.Value.IsEnabled);

        using var provider = new ServiceCollection().BuildServiceProvider();
        using var listener = new SnmpTrapListenerService(
            opts,
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<SnmpTrapListenerService>.Instance);

        await listener.StartAsync(CancellationToken.None);
        Assert.Null(listener.UdpEndpoint);
        await listener.StopAsync(CancellationToken.None);

        Assert.Equal(0, listener.IngestedMessages);
        Assert.Equal(0, listener.DroppedMessages);
        Assert.Equal(0, listener.RejectedMessages);
        Assert.Equal(0, listener.FailedSeals);
        Assert.Equal(0, listener.UnprocessedSealedMessages);
        Assert.Equal(0, listener.AbortedOnShutdown);
    }

    [Fact]
    public void UdpListenerSupport_Resolves_MappedIpv6_And_Normalizes_Cidrs()
    {
        var ep = new IPEndPoint(IPAddress.Parse("::ffff:10.20.30.40"), 5162);
        var sa = ep.Serialize();
        byte[] cache = new byte[16];
        int cacheLen = 0;
        long cacheScope = 0;
        IPAddress cachedPeer = IPAddress.None;

        var first = UdpListenerSupport.ResolvePeerAddress(sa, cache, ref cacheLen, ref cacheScope, ref cachedPeer, out int port1);
        var second = UdpListenerSupport.ResolvePeerAddress(sa, cache, ref cacheLen, ref cacheScope, ref cachedPeer, out int port2);
        Assert.Equal(5162, port1);
        Assert.Equal(5162, port2);
        Assert.Same(first, second);

        var rules = UdpListenerSupport.ParseCidrs(
            [new SnmpTenantSource { Cidr = "::ffff:10.20.0.0/112", TenantId = "tenant-v6" }],
            s => s.Cidr,
            s => s.TenantId,
            "Siem:SnmpTrap:TenantSources");
        Assert.Equal("tenant-v6", UdpListenerSupport.ResolveTenantId(rules, IPAddress.Parse("::ffff:10.20.1.5")));
        Assert.Equal(TenantIds.Default, UdpListenerSupport.ResolveTenantId(rules, IPAddress.Parse("192.168.1.1")));

        Assert.Throws<InvalidOperationException>(() => UdpListenerSupport.ParseCidrs(
            [new SnmpTenantSource { Cidr = "10.0.0.0/8", TenantId = "bad tenant!" }],
            s => s.Cidr,
            s => s.TenantId,
            "Siem:SnmpTrap:TenantSources"));
    }

    private static byte[] BuildV2cTrap(string community, string trapOid)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(Encoding.UTF8.GetBytes(community));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                writer.WriteInteger(1);
                writer.WriteInteger(0);
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.2.1.1.3.0");
                        writer.WriteInteger(0, new Asn1Tag(TagClass.Application, 3));
                    }
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.6.3.1.1.4.1.0");
                        writer.WriteObjectIdentifier(trapOid);
                    }
                }
            }
        }

        return writer.Encode();
    }

    private sealed class BlockingTestPipeline : IEventIngestionPipeline
    {
        private readonly Task _blocker;
        private readonly ConcurrentBag<(string? Tenant, TumLogEntry Entry)> _ingested;
        private readonly TaskCompletionSource? _firstEntered;

        public BlockingTestPipeline(
            Task blocker,
            ConcurrentBag<(string? Tenant, TumLogEntry Entry)> ingested,
            TaskCompletionSource? firstEntered = null)
        {
            _blocker = blocker;
            _ingested = ingested;
            _firstEntered = firstEntered;
        }

        public async Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            _firstEntered?.TrySetResult();
            await _blocker.WaitAsync(cancellationToken).ConfigureAwait(false);
            _ingested.Add((TenantScope.Current, entry));
            return new IngestLogResponse { LogId = entry.LogId };
        }
    }

    private sealed class ThrowOnceThenSucceedPipeline : IEventIngestionPipeline
    {
        private int _calls;

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => Task.FromResult(new IngestLogResponse { LogId = entry.LogId });

        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(
            IReadOnlyList<TumLogEntry> entries,
            CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                throw new IOException("Simulated ledger directory creation failure");
            }

            IReadOnlyList<IngestBatchResult> results = entries
                .Select(e => new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null))
                .ToList();
            return Task.FromResult(results);
        }
    }

    private sealed class PreSealCancelPipeline : IEventIngestionPipeline
    {
        private readonly TaskCompletionSource _entered;

        public PreSealCancelPipeline(TaskCompletionSource entered) => _entered = entered;

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => Task.FromResult(new IngestLogResponse { LogId = entry.LogId });

        public async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(
            IReadOnlyList<TumLogEntry> entries,
            CancellationToken cancellationToken = default)
        {
            _entered.TrySetResult();
            try
            {
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
                return Array.Empty<IngestBatchResult>();
            }
            catch (OperationCanceledException oce)
            {
                return entries.Select(_ => new IngestBatchResult(null, oce)).ToList();
            }
        }
    }

    [Fact]
    public async Task ParallelDecodeBatch_PreservesReceiveOrderForUsmTimeliness()
    {
        var user = new SnmpV3UserOptions
        {
            Username = "batch-order-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthNoPriv,
            AuthProtocol = SnmpV3AuthProtocol.HmacSha256,
            AuthPassphrase = "auth-password-1234"
        };
        byte[] engineId = [0x80, 0x00, 0x00, 0x09, 0x01, 0x05];

        var ingested = new ConcurrentBag<(string? Tenant, TumLogEntry Entry)>();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var services = new ServiceCollection();
        services.AddSingleton<IEventIngestionPipeline>(new BlockingTestPipeline(gate.Task, ingested));
        await using var provider = services.BuildServiceProvider();
        var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();

        var opts = Options.Create(new SnmpTrapListenerOptions
        {
            UdpPort = 0,
            BindAddress = "127.0.0.1",
            QueueCapacity = 128,
            V3Users = { user }
        });

        using var listener = new SnmpTrapListenerService(opts, scopeFactory, NullLogger<SnmpTrapListenerService>.Instance);
        await listener.StartAsync(CancellationToken.None);

        // Send 32+ packets in one queued batch: first half at boots=5, second half at boots=6.
        // Release the pipeline gate only after all packets are queued so Parallel.For runs on the batch.
        const int totalPackets = 40;
        using (var udp = new UdpClient())
        {
            for (int i = 0; i < totalPackets; i++)
            {
                int boots = i < 20 ? 5 : 6;
                int time = 100 + i;
                byte[] packet = SnmpTrapParserTests.BuildV3Packet(user, authFlag: true, privFlag: false, engineId, boots, time, "1.3.6.1.6.3.1.1.5.1");
                await udp.SendAsync(packet, listener.UdpEndpoint!);
            }

            await Task.Delay(150);
        }

        gate.TrySetResult();

        var ingestDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < ingestDeadline && listener.IngestedMessages < totalPackets)
        {
            await Task.Delay(20);
        }

        await listener.StopAsync(CancellationToken.None);

        Assert.Equal(totalPackets, listener.IngestedMessages);
        Assert.Equal(0, listener.RejectedMessages);
    }

    private sealed class FaultingScopeFactory : IServiceScopeFactory
    {
        public IServiceScope CreateScope() => throw new InvalidOperationException("Simulated DI scope failure");
    }
}
