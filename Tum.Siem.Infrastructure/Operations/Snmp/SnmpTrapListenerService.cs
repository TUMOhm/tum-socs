// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations.Snmp;

/// <summary>
/// Receives SNMPv1, SNMPv2c, and SNMPv3 traps/informs over UDP (default port 162) and feeds authenticated,
/// parsed events through <see cref="IEventIngestionPipeline"/>. Network receive and ingestion are decoupled by
/// a bounded queue with a byte budget; overflow drops datagrams and increments <see cref="DroppedMessages"/>.
/// </summary>
public sealed class SnmpTrapListenerService : BackgroundService
{
    private const int IngestBatchSize = 1024;
    private const int ParallelDecodeThreshold = 32;
    private static readonly int DecodeParallelism = Math.Max(1, Environment.ProcessorCount / 2);
    private const int UdpReceiveBufferBytes = 8 * 1024 * 1024;
    private static readonly TimeSpan ShutdownDrainTimeout = TimeSpan.FromSeconds(5);

    private readonly SnmpTrapListenerOptions _options;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<SnmpTrapListenerService> _logger;
    private readonly Channel<SnmpTrapDatagram> _queue;
    private readonly QueueByteBudget _byteBudget;
    private readonly CancellationTokenSource _drainCts = new();
    private readonly IReadOnlyList<CidrRule> _tenantSources;

    private UdpClient? _udp;
    private Task? _consumerTask;
    private long _droppedMessages;
    private long _ingestedMessages;
    private long _rejectedMessages;
    private long _failedSeals;
    private long _unprocessedSealedMessages;
    private long _abortedOnShutdown;

    /// <summary>
    /// Initializes a new <see cref="SnmpTrapListenerService"/>.
    /// Non-default <see cref="SnmpTrapListenerOptions.TenantSources"/> mappings require
    /// <c>Siem:Tenancy:Enabled=true</c> when <paramref name="configuration"/> is supplied.
    /// </summary>
    public SnmpTrapListenerService(
        IOptions<SnmpTrapListenerOptions> options,
        IServiceScopeFactory scopeFactory,
        ILogger<SnmpTrapListenerService> logger,
        IConfiguration? configuration = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        _queue = Channel.CreateBounded<SnmpTrapDatagram>(new BoundedChannelOptions(Math.Max(1, _options.QueueCapacity))
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        _byteBudget = new QueueByteBudget(Math.Max(1, _options.MaxQueueBytes));
        _tenantSources = UdpListenerSupport.ParseCidrs(
            _options.TenantSources,
            static s => s.Cidr,
            static s => s.TenantId,
            "Siem:SnmpTrap:TenantSources");

        if (configuration != null &&
            !(bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenancyEnabled) && tenancyEnabled) &&
            _tenantSources.Any(s => !string.Equals(s.TenantId, TenantIds.Default, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException(
                "Siem:SnmpTrap:TenantSources contains non-default tenant mappings, which require Siem:Tenancy:Enabled=true.");
        }
    }

    public IPEndPoint? UdpEndpoint { get; private set; }

    public long DroppedMessages => Interlocked.Read(ref _droppedMessages);
    public int QueueDepth => _queue.Reader.Count;
    public int QueueCapacity => Math.Max(1, _options.QueueCapacity);
    public long IngestedMessages => Interlocked.Read(ref _ingestedMessages);
    public long RejectedMessages => Interlocked.Read(ref _rejectedMessages);
    public long FailedSeals => Interlocked.Read(ref _failedSeals);
    public long UnprocessedSealedMessages => Interlocked.Read(ref _unprocessedSealedMessages);
    public long AbortedOnShutdown => Interlocked.Read(ref _abortedOnShutdown);

    public static List<(string Tenant, List<int> Indexes)> TenantRuns(int count, Func<int, string> tenantOf)
        => UdpListenerSupport.TenantRuns(count, tenantOf);

    public string TenantFor(IPAddress peer)
        => UdpListenerSupport.ResolveTenantId(_tenantSources, peer);

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        if (_options.UdpPort is { } udpPort)
        {
            var address = IPAddress.Parse(_options.BindAddress);
            (_udp, UdpEndpoint) = UdpListenerSupport.BindUdpClient(
                address, udpPort, UdpReceiveBufferBytes, _logger, "SNMP Trap");
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var receiveCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var consumer = ConsumeAsync(_drainCts.Token);
        _consumerTask = consumer;
        var receiver = ReceiveUdpAsync(receiveCts.Token);
        try
        {
            var first = await Task.WhenAny(receiver, consumer).ConfigureAwait(false);
            if (first == consumer)
            {
                await receiveCts.CancelAsync().ConfigureAwait(false);
                await receiver.ConfigureAwait(false);
                await consumer.ConfigureAwait(false);
                return;
            }

            await receiver.ConfigureAwait(false);
        }
        finally
        {
            await receiveCts.CancelAsync().ConfigureAwait(false);
            _queue.Writer.TryComplete();
            try
            {
                if (consumer.IsCompleted)
                {
                    await consumer.ConfigureAwait(false);
                }
                else
                {
                    // Signaling _drainCts stops new batches/tenant runs from starting at ShutdownDrainTimeout,
                    // but does not guarantee immediate completion because an active WORM Flush(true) cannot be
                    // interrupted mid-write. If the active write outlasts the deadline, we abort unstarted queued
                    // datagrams and let the committing batch finish without disposing _drainCts underneath it.
                    _drainCts.CancelAfter(ShutdownDrainTimeout);
                    await consumer.WaitAsync(ShutdownDrainTimeout, CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                long aborted = DrainUnstartedQueueOnShutdown();
                _logger.LogWarning("SNMP Trap shutdown drain exceeded {Timeout}s; {Aborted} accepted datagrams were not ingested.",
                    ShutdownDrainTimeout.TotalSeconds, aborted);
            }
            catch (TimeoutException)
            {
                await _drainCts.CancelAsync().ConfigureAwait(false);
                long aborted = DrainUnstartedQueueOnShutdown();
                _logger.LogWarning(
                    "SNMP Trap shutdown drain exceeded {Timeout}s while an active WORM batch is still committing; {Aborted} queued datagrams were aborted and the active write will finish without interruption.",
                    ShutdownDrainTimeout.TotalSeconds, aborted);
            }
        }
    }

    private long DrainUnstartedQueueOnShutdown()
    {
        long left = 0;
        long abortedBytes = 0;
        while (_queue.Reader.TryRead(out var dropped))
        {
            left++;
            abortedBytes += dropped.EstimatedBytes;
        }

        if (abortedBytes > 0)
        {
            _byteBudget.Release(abortedBytes);
        }

        return Interlocked.Add(ref _abortedOnShutdown, left);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        Interlocked.Exchange(ref _udp, null)?.Dispose();
    }

    public override void Dispose()
    {
        var consumer = _consumerTask;
        if (consumer is { IsCompleted: false })
        {
            _ = consumer.ContinueWith(
                static (t, state) =>
                {
                    _ = t.Exception;
                    ((CancellationTokenSource)state!).Dispose();
                },
                _drainCts,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
        else
        {
            _drainCts.Dispose();
        }

        Interlocked.Exchange(ref _udp, null)?.Dispose();
        base.Dispose();
    }

    private Task ReceiveUdpAsync(CancellationToken stoppingToken)
    {
        if (_udp == null)
        {
            return Task.CompletedTask;
        }

        return UdpListenerSupport.RunUdpReceiveLoop(
            _udp.Client,
            _options.MaxDatagramBytes,
            TryEnqueueUdp,
            RecordDrop,
            static () => { },
            _logger,
            "SNMP Trap",
            "tum-snmp-udp-rx",
            stoppingToken);
    }

    private async Task ConsumeAsync(CancellationToken drainToken)
    {
        var batch = new List<SnmpTrapDatagram>(IngestBatchSize);
        while (await _queue.Reader.WaitToReadAsync(drainToken).ConfigureAwait(false))
        {
            batch.Clear();
            long batchBytes = 0;
            while (batch.Count < IngestBatchSize && _queue.Reader.TryRead(out var message))
            {
                batch.Add(message);
                batchBytes += message.EstimatedBytes;
            }

            if (batchBytes > 0)
            {
                _byteBudget.Release(batchBytes);
            }

            int pending = batch.Count;
            try
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var pipeline = scope.ServiceProvider.GetRequiredService<IEventIngestionPipeline>();

                drainToken.ThrowIfCancellationRequested();
                var entries = new List<TumLogEntry>(batch.Count);
                var peers = new List<IPAddress>(batch.Count);

                var parsed = new SnmpDeferredParseResult[batch.Count];
                if (batch.Count >= ParallelDecodeThreshold && DecodeParallelism > 1)
                {
                    Parallel.For(0, batch.Count, new ParallelOptions
                    {
                        MaxDegreeOfParallelism = DecodeParallelism,
                        CancellationToken = drainToken
                    }, i =>
                    {
                        var item = batch[i];
                        parsed[i] = SnmpTrapParser.TryParseDeferredTimeliness(item.Payload, item.Peer, item.PeerPort, _options);
                    });
                }
                else
                {
                    for (int i = 0; i < batch.Count; i++)
                    {
                        drainToken.ThrowIfCancellationRequested();
                        var item = batch[i];
                        parsed[i] = SnmpTrapParser.TryParseDeferredTimeliness(item.Payload, item.Peer, item.PeerPort, _options);
                    }
                }

                for (int i = 0; i < batch.Count; i++)
                {
                    SnmpParseResult itemResult = parsed[i].Result;
                    if (itemResult.Success &&
                        parsed[i].Timeliness is { } timeliness &&
                        !SnmpTrapParser.CheckAndUpdateUsmTimeliness(_options, timeliness.EngineId, timeliness.EngineBoots, timeliness.EngineTime))
                    {
                        itemResult = SnmpParseResult.Fail("SNMPv3 message outside USM time window.");
                    }

                    if (itemResult.Success && itemResult.Entry is { } entry)
                    {
                        entries.Add(entry);
                        peers.Add(batch[i].Peer);
                    }
                    else
                    {
                        pending--;
                        RecordRejection(batch[i].Peer, itemResult.RejectionReason);
                    }
                }

                foreach (var (tenant, indexes) in TenantRuns(entries.Count, i => TenantFor(peers[i])))
                {
                    drainToken.ThrowIfCancellationRequested();

                    using var tenantScope = TenantScope.Use(tenant);
                    IReadOnlyList<IngestBatchResult> results;
                    try
                    {
                        results = await pipeline.IngestBatchAsync(indexes.Select(i => entries[i]).ToList(), drainToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        pending -= indexes.Count;
                        Interlocked.Add(ref _failedSeals, indexes.Count);
                        _logger.LogError(ex, "Failed to ingest SNMP trap batch of {Count} event(s) for tenant {Tenant}.", indexes.Count, tenant);
                        continue;
                    }

                    pending -= indexes.Count;
                    for (int r = 0; r < results.Count; r++)
                    {
                        if (results[r].Error is not { } error)
                        {
                            Interlocked.Increment(ref _ingestedMessages);
                            continue;
                        }

                        if (results[r].SealedEntry is { } sealedEntry)
                        {
                            if (await UdpListenerSupport.TryResumeSealedAsync(
                                    pipeline, entries[indexes[r]], sealedEntry, peers[indexes[r]], error, _logger, "SNMP trap", drainToken).ConfigureAwait(false))
                            {
                                Interlocked.Increment(ref _ingestedMessages);
                            }
                            else
                            {
                                Interlocked.Increment(ref _unprocessedSealedMessages);
                            }
                        }
                        else if (error is OperationCanceledException && drainToken.IsCancellationRequested)
                        {
                            Interlocked.Increment(ref _abortedOnShutdown);
                        }
                        else
                        {
                            Interlocked.Increment(ref _failedSeals);
                            _logger.LogError(error, "Failed to ingest SNMP trap from {Peer} before sealing in ledger.", peers[indexes[r]]);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (drainToken.IsCancellationRequested)
            {
                Interlocked.Add(ref _abortedOnShutdown, pending);
                throw;
            }
        }
    }

    private bool TryEnqueueUdp(byte[] payload, IPAddress peer, int peerPort)
    {
        long bytes = Math.Max(1L, payload.Length);
        if (!_byteBudget.TryAcquire(bytes))
        {
            return false;
        }

        if (_queue.Writer.TryWrite(new SnmpTrapDatagram(payload, peer, peerPort, bytes)))
        {
            return true;
        }

        _byteBudget.Release(bytes);
        return false;
    }

    private void RecordDrop(string reason)
    {
        long dropped = Interlocked.Increment(ref _droppedMessages);
        if (dropped == 1 || dropped % 1000 == 0)
        {
            _logger.LogWarning("Dropped SNMP Trap UDP datagram ({Reason}); {Dropped} dropped in total.", reason, dropped);
        }
    }

    private void RecordRejection(IPAddress peer, string? reason)
    {
        long rejected = Interlocked.Increment(ref _rejectedMessages);
        if (rejected == 1 || rejected % 1000 == 0)
        {
            _logger.LogWarning("Rejected SNMP Trap datagram from {Peer} ({Reason}); {Rejected} rejected in total.",
                peer, reason ?? "invalid", rejected);
        }
    }

    private readonly record struct SnmpTrapDatagram(byte[] Payload, IPAddress Peer, int PeerPort, long EstimatedBytes);
}
