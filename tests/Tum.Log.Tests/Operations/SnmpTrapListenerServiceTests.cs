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
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ingested = new ConcurrentBag<(string? Tenant, TumLogEntry Entry)>();
        var pipeline = new BlockingTestPipeline(gate.Task, ingested);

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

        // Send enough packets while the consumer is blocked on the first batch to overflow QueueCapacity=2.
        for (int i = 0; i < 40; i++)
        {
            await udp.SendAsync(packet, listener.UdpEndpoint!);
        }

        var dropDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < dropDeadline && listener.DroppedMessages == 0)
        {
            await Task.Delay(20);
        }
        Assert.True(listener.DroppedMessages > 0, "Expected DroppedMessages > 0 when queue is full.");

        // Unblock pipeline and verify clean shutdown drain.
        gate.TrySetResult();
        await listener.StopAsync(CancellationToken.None);

        Assert.True(listener.IngestedMessages >= 1);
        Assert.Equal(0, listener.AbortedOnShutdown);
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

        public BlockingTestPipeline(Task blocker, ConcurrentBag<(string? Tenant, TumLogEntry Entry)> ingested)
        {
            _blocker = blocker;
            _ingested = ingested;
        }

        public async Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            await _blocker.WaitAsync(cancellationToken).ConfigureAwait(false);
            _ingested.Add((TenantScope.Current, entry));
            return new IngestLogResponse { LogId = entry.LogId };
        }
    }
}
