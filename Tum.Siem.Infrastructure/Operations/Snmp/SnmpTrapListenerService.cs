// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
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
    private readonly IReadOnlyList<(IPNetwork Range, string TenantId)> _tenantSources;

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
        _tenantSources = ParseTenantSources(_options.TenantSources);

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
    public long IngestedMessages => Interlocked.Read(ref _ingestedMessages);
    public long RejectedMessages => Interlocked.Read(ref _rejectedMessages);
    public long FailedSeals => Interlocked.Read(ref _failedSeals);
    public long UnprocessedSealedMessages => Interlocked.Read(ref _unprocessedSealedMessages);
    public long AbortedOnShutdown => Interlocked.Read(ref _abortedOnShutdown);

    private static List<(IPNetwork Range, string TenantId)> ParseTenantSources(IEnumerable<SnmpTenantSource>? sources)
    {
        var parsed = new List<(IPNetwork Range, string TenantId)>();
        foreach (var source in sources ?? Enumerable.Empty<SnmpTenantSource>())
        {
            if (!IPNetwork.TryParse(source.Cidr?.Trim(), out var range))
            {
                throw new InvalidOperationException($"Siem:SnmpTrap:TenantSources: '{source.Cidr}' is not a CIDR range.");
            }

            string tenant = TenantIds.Normalize(source.TenantId);
            if (!TenantIds.IsValid(tenant))
            {
                throw new InvalidOperationException($"Siem:SnmpTrap:TenantSources: '{source.TenantId}' is not a valid tenant id.");
            }

            if (range.BaseAddress.IsIPv4MappedToIPv6 && range.PrefixLength >= 96)
            {
                range = new IPNetwork(range.BaseAddress.MapToIPv4(), range.PrefixLength - 96);
            }

            parsed.Add((range, tenant));
        }

        return parsed.OrderByDescending(s => s.Range.PrefixLength).ToList();
    }

    public static List<(string Tenant, List<int> Indexes)> TenantRuns(int count, Func<int, string> tenantOf)
    {
        var runs = new List<(string Tenant, List<int> Indexes)>();
        for (int i = 0; i < count; i++)
        {
            string tenant = tenantOf(i);
            if (runs.Count == 0 || runs[^1].Tenant != tenant)
            {
                runs.Add((tenant, new List<int>()));
            }

            runs[^1].Indexes.Add(i);
        }

        return runs;
    }

    public string TenantFor(IPAddress peer)
    {
        IPAddress address = peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer;
        foreach (var (range, tenant) in _tenantSources)
        {
            if (range.Contains(address))
            {
                return tenant;
            }
        }

        return TenantIds.Default;
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        if (_options.UdpPort is { } udpPort)
        {
            var address = IPAddress.Parse(_options.BindAddress);
            _udp = new UdpClient(new IPEndPoint(address, udpPort));
            _udp.Client.ReceiveBufferSize = UdpReceiveBufferBytes;
            int actualRcvBuf = _udp.Client.ReceiveBufferSize;
            int effectiveRcvBuf = OperatingSystem.IsLinux() ? actualRcvBuf / 2 : actualRcvBuf;
            UdpEndpoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
            _logger.LogInformation("SNMP Trap UDP listener bound to {Endpoint} (SO_RCVBUF={ReceiveBufferBytes} bytes).", UdpEndpoint, actualRcvBuf);
            if (effectiveRcvBuf < UdpReceiveBufferBytes)
            {
                _logger.LogWarning(
                    "SNMP Trap UDP SO_RCVBUF is capped at {Actual} bytes (requested {Requested} bytes); raise net.core.rmem_max on the host if kernel UDP drops occur under bursts.",
                    effectiveRcvBuf, UdpReceiveBufferBytes);
            }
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
                receiveCts.Cancel();
                await receiver.ConfigureAwait(false);
                await consumer.ConfigureAwait(false);
                return;
            }

            await receiver.ConfigureAwait(false);
        }
        finally
        {
            receiveCts.Cancel();
            _queue.Writer.TryComplete();
            if (!consumer.IsCompleted)
            {
                // Signaling _drainCts stops new batches/tenant runs from starting at ShutdownDrainTimeout,
                // but does not guarantee immediate completion because an active WORM Flush(true) cannot be
                // interrupted mid-write. If the active write outlasts the deadline, we abort unstarted queued
                // datagrams and let the committing batch finish without disposing _drainCts underneath it.
                _drainCts.CancelAfter(ShutdownDrainTimeout);
                try
                {
                    await consumer.WaitAsync(ShutdownDrainTimeout).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    long aborted = DrainUnstartedQueueOnShutdown();
                    _logger.LogWarning("SNMP Trap shutdown drain exceeded {Timeout}s; {Aborted} accepted datagrams were not ingested.",
                        ShutdownDrainTimeout.TotalSeconds, aborted);
                }
                catch (TimeoutException)
                {
                    _drainCts.Cancel();
                    long aborted = DrainUnstartedQueueOnShutdown();
                    _logger.LogWarning(
                        "SNMP Trap shutdown drain exceeded {Timeout}s while an active WORM batch is still committing; {Aborted} queued datagrams were aborted and the active write will finish without interruption.",
                        ShutdownDrainTimeout.TotalSeconds, aborted);
                }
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

        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var socket = _udp.Client;
        var thread = new Thread(() =>
        {
            try
            {
                var buffer = new byte[65_536];
                var remoteAddress = new SocketAddress(socket.AddressFamily);
                var cachedIpBytes = new byte[16];
                int cachedIpLen = 0;
                long cachedScopeId = 0;
                IPAddress cachedPeer = IPAddress.None;
                int maxDatagramBytes = _options.MaxDatagramBytes;

                while (!stoppingToken.IsCancellationRequested)
                {
                    bool ready;
                    try
                    {
                        ready = socket.Poll(100_000, SelectMode.SelectRead);
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException) when (stoppingToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (SocketException ex)
                    {
                        _logger.LogDebug(ex, "SNMP Trap UDP poll error.");
                        continue;
                    }

                    if (!ready)
                    {
                        continue;
                    }

                    do
                    {
                        int received;
                        try
                        {
                            received = socket.ReceiveFrom(buffer, SocketFlags.None, remoteAddress);
                        }
                        catch (ObjectDisposedException)
                        {
                            return;
                        }
                        catch (SocketException) when (stoppingToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock)
                        {
                            remoteAddress = new SocketAddress(socket.AddressFamily);
                            break;
                        }
                        catch (SocketException ex)
                        {
                            remoteAddress = new SocketAddress(socket.AddressFamily);
                            _logger.LogDebug(ex, "SNMP Trap UDP receive error.");
                            break;
                        }

                        if (received <= 0)
                        {
                            continue;
                        }

                        if (received > maxDatagramBytes)
                        {
                            RecordDrop("oversized datagram");
                            continue;
                        }

                        var peer = ResolvePeerAddress(remoteAddress, cachedIpBytes, ref cachedIpLen, ref cachedScopeId, ref cachedPeer, out int peerPort);
                        byte[] payload = buffer.AsSpan(0, received).ToArray();
                        if (!TryEnqueueUdp(payload, peer, peerPort))
                        {
                            RecordDrop("queue full");
                        }
                    }
                    while (!stoppingToken.IsCancellationRequested && socket.Available > 0);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || stoppingToken.IsCancellationRequested)
            {
                // Host shutdown.
            }
            catch (Exception ex)
            {
                done.TrySetException(ex);
                return;
            }
            finally
            {
                done.TrySetResult();
            }
        })
        {
            IsBackground = true,
            Name = "tum-snmp-udp-rx",
            Priority = ThreadPriority.AboveNormal
        };

        thread.Start();
        return done.Task;
    }

    private static IPAddress ResolvePeerAddress(
        SocketAddress remoteAddress,
        byte[] cachedIpBytes,
        ref int cachedIpLen,
        ref long cachedScopeId,
        ref IPAddress cachedPeer,
        out int peerPort)
    {
        peerPort = remoteAddress.Size >= 4
            ? BinaryPrimitives.ReadUInt16BigEndian(remoteAddress.Buffer.Span.Slice(2, 2))
            : 0;

        ReadOnlySpan<byte> addrSpan = ReadOnlySpan<byte>.Empty;
        long scopeId = 0;
        var span = remoteAddress.Buffer.Span;
        if (remoteAddress.Family == AddressFamily.InterNetwork && remoteAddress.Size >= 8)
        {
            addrSpan = span.Slice(4, 4);
        }
        else if (remoteAddress.Family == AddressFamily.InterNetworkV6 && remoteAddress.Size >= 24)
        {
            addrSpan = span.Slice(8, 16);
            if (remoteAddress.Size >= 28)
            {
                scopeId = BitConverter.ToUInt32(span.Slice(24, 4));
            }
        }

        if (addrSpan.IsEmpty)
        {
            return IPAddress.None;
        }

        if (addrSpan.Length == cachedIpLen && scopeId == cachedScopeId && addrSpan.SequenceEqual(cachedIpBytes.AsSpan(0, cachedIpLen)))
        {
            return cachedPeer;
        }

        addrSpan.CopyTo(cachedIpBytes);
        cachedIpLen = addrSpan.Length;
        cachedScopeId = scopeId;
        cachedPeer = addrSpan.Length == 16 ? new IPAddress(addrSpan, scopeId) : new IPAddress(addrSpan);
        return cachedPeer;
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

                var parsed = new SnmpParseResult[batch.Count];
                if (batch.Count >= ParallelDecodeThreshold && DecodeParallelism > 1)
                {
                    Parallel.For(0, batch.Count, new ParallelOptions
                    {
                        MaxDegreeOfParallelism = DecodeParallelism,
                        CancellationToken = drainToken
                    }, i =>
                    {
                        var item = batch[i];
                        parsed[i] = SnmpTrapParser.TryParse(item.Payload, item.Peer, item.PeerPort, _options);
                    });
                }
                else
                {
                    for (int i = 0; i < batch.Count; i++)
                    {
                        drainToken.ThrowIfCancellationRequested();
                        var item = batch[i];
                        parsed[i] = SnmpTrapParser.TryParse(item.Payload, item.Peer, item.PeerPort, _options);
                    }
                }

                for (int i = 0; i < batch.Count; i++)
                {
                    if (parsed[i].Success && parsed[i].Entry is { } entry)
                    {
                        entries.Add(entry);
                        peers.Add(batch[i].Peer);
                    }
                    else
                    {
                        pending--;
                        RecordRejection(batch[i].Peer, parsed[i].RejectionReason);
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
                            if (await TryResumeSealedAsync(pipeline, entries[indexes[r]], sealedEntry, peers[indexes[r]], error, drainToken).ConfigureAwait(false))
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

    private async Task<bool> TryResumeSealedAsync(
        IEventIngestionPipeline pipeline,
        TumLogEntry rawEntry,
        TumLogEntry sealedEntry,
        IPAddress peer,
        Exception initialError,
        CancellationToken drainToken)
    {
        if (drainToken.IsCancellationRequested)
        {
            _logger.LogError(
                initialError,
                "SNMP trap event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal processing could not finish before shutdown drain.",
                sealedEntry.LogId,
                peer);
            return false;
        }

        try
        {
            await pipeline.ResumeSealedAsync(rawEntry, sealedEntry, drainToken).ConfigureAwait(false);
            _logger.LogWarning(
                initialError,
                "Recovered post-seal processing for sealed SNMP trap event {LogId} from {Peer} via ResumeSealedAsync.",
                sealedEntry.LogId,
                peer);
            return true;
        }
        catch (Exception resumeError)
        {
            _logger.LogError(
                resumeError,
                "SNMP trap event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal resume failed.",
                sealedEntry.LogId,
                peer);
            return false;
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

    private sealed class QueueByteBudget
    {
        private readonly long _limit;
        private readonly object _gate = new();
        private long _used;

        public QueueByteBudget(long limit) => _limit = Math.Max(1, limit);

        public bool TryAcquire(long bytes)
        {
            lock (_gate)
            {
                if (bytes > _limit - _used)
                {
                    return false;
                }

                _used += bytes;
                return true;
            }
        }

        public void Release(long bytes)
        {
            lock (_gate)
            {
                _used = Math.Max(0, _used - bytes);
            }
        }
    }
}
