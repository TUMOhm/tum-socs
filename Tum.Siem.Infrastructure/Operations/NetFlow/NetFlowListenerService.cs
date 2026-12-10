// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations.NetFlow;

/// <summary>
/// Receives NetFlow (v5/v9) and IPFIX (v10) datagrams over UDP and ingests parsed flow records
/// through <see cref="IEventIngestionPipeline"/>. Network receive and parsing/ingestion are decoupled
/// by a bounded queue: UDP drops (and counts) on overflow or oversized datagrams.
/// </summary>
public sealed class NetFlowListenerService : BackgroundService, IDisposable
{
    private const int IngestBatchSize = 1024;
    private const int UdpReceiveBufferBytes = 8 * 1024 * 1024;
    private static readonly TimeSpan ShutdownDrainTimeout = TimeSpan.FromSeconds(5);

    private readonly NetFlowListenerOptions _options;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<NetFlowListenerService> _logger;
    private readonly ITenantContext? _tenantContext;
    private readonly NetFlowTemplateCache _templateCache;
    private readonly Channel<QueuedNetFlowDatagram> _queue;
    private readonly QueueByteBudget _byteBudget;
    private readonly IReadOnlyList<(IPNetwork Range, string TenantId)> _tenantSources;
    private readonly CancellationTokenSource _drainCts = new();

    private UdpClient? _udp;
    private Task? _consumerTask;
    private int _drainCtsDisposed;
    private long _receivedPackets;
    private long _ingestedFlows;
    private long _droppedPackets;
    private long _malformedPackets;
    private long _failedSeals;
    private long _unprocessedSealedMessages;
    private long _abortedOnShutdown;

    public NetFlowListenerService(
        IOptions<NetFlowListenerOptions> options,
        IServiceScopeFactory scopeFactory,
        ILogger<NetFlowListenerService> logger,
        ITenantContext? tenantContext = null,
        IConfiguration? configuration = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _tenantContext = tenantContext;

        bool tenancyEnabled = configuration != null
            && bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenancyFlag)
            && tenancyFlag;

        _tenantSources = ParseTenantSources(_options.TenantSources, tenancyEnabled);
        _templateCache = new NetFlowTemplateCache(_options);
        _queue = Channel.CreateBounded<QueuedNetFlowDatagram>(new BoundedChannelOptions(Math.Max(1, _options.QueueCapacity))
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        _byteBudget = new QueueByteBudget(Math.Max(1, _options.MaxQueueBytes));
    }

    /// <summary>Bound UDP endpoint, once started (useful when the configured port is 0).</summary>
    public IPEndPoint? UdpEndpoint { get; private set; }

    /// <summary>Total UDP datagrams received from the socket.</summary>
    public long ReceivedPackets => Interlocked.Read(ref _receivedPackets);

    /// <summary>Flow records handed to the ingestion pipeline and processed cleanly (including post-seal resumes).</summary>
    public long IngestedFlows => Interlocked.Read(ref _ingestedFlows);

    /// <summary>UDP datagrams discarded because the queue/byte budget was full or the datagram exceeded <see cref="NetFlowListenerOptions.MaxDatagramBytes"/>.</summary>
    public long DroppedPackets => Interlocked.Read(ref _droppedPackets);

    /// <summary>UDP datagrams rejected by <see cref="NetFlowParser"/> as malformed, truncated, or exceeding record limits.</summary>
    public long MalformedPackets => Interlocked.Read(ref _malformedPackets);

    /// <summary>Flow records whose pipeline ingest failed before the WORM ledger sealed them.</summary>
    public long FailedSeals => Interlocked.Read(ref _failedSeals);

    /// <summary>Flow records sealed in the WORM ledger whose post-seal detection/processing could not finish.</summary>
    public long UnprocessedSealedMessages => Interlocked.Read(ref _unprocessedSealedMessages);

    /// <summary>Accepted datagrams or unsubmitted flows dropped when the shutdown drain deadline elapsed.</summary>
    public long AbortedOnShutdown => Interlocked.Read(ref _abortedOnShutdown);

    /// <summary>Bad ranges, invalid tenant IDs, or non-default tenants when tenancy is disabled fail startup loudly.</summary>
    private static List<(IPNetwork Range, string TenantId)> ParseTenantSources(
        IReadOnlyDictionary<string, string>? sources,
        bool tenancyEnabled)
    {
        var parsed = new List<(IPNetwork Range, string TenantId)>();
        if (sources == null)
        {
            return parsed;
        }

        foreach (var (cidr, rawTenantId) in sources)
        {
            if (!IPNetwork.TryParse(cidr?.Trim(), out var range))
            {
                throw new InvalidOperationException($"{NetFlowListenerOptions.SectionName}:TenantSources: '{cidr}' is not a CIDR range.");
            }

            string tenant = TenantIds.Normalize(rawTenantId);
            if (!TenantIds.IsValid(tenant))
            {
                throw new InvalidOperationException($"{NetFlowListenerOptions.SectionName}:TenantSources: '{rawTenantId}' is not a valid tenant id.");
            }

            if (!tenancyEnabled && !string.Equals(tenant, TenantIds.Default, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"{NetFlowListenerOptions.SectionName}:TenantSources: non-default tenant '{tenant}' cannot be configured when Siem:Tenancy:Enabled is not true.");
            }

            // Peers arrive as plain IPv4 (mapped ones are unmapped in TenantFor), so ::ffff:a.b.c.d/n becomes a.b.c.d/(n-96).
            if (range.BaseAddress.IsIPv4MappedToIPv6 && range.PrefixLength >= 96)
            {
                range = new IPNetwork(range.BaseAddress.MapToIPv4(), range.PrefixLength - 96);
            }

            parsed.Add((range, tenant));
        }

        return parsed.OrderByDescending(s => s.Range.PrefixLength).ToList();
    }

    /// <summary>Indexes 0..count-1 split into runs of consecutive items with the same tenant, in order.</summary>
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

    /// <summary>The tenant an exporter belongs to (most specific matching range), or the default tenant.</summary>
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

        return _tenantContext?.TenantId is { Length: > 0 } current ? current : TenantIds.Default;
    }

    /// <summary>Binds the UDP socket before the host reports started, so a port conflict fails start-up loudly.</summary>
    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var address = IPAddress.Parse(_options.BindAddress.Trim());
        if (_options.UdpPort is { } udpPort)
        {
            _udp = new UdpClient(new IPEndPoint(address, udpPort));
            _udp.Client.ReceiveBufferSize = UdpReceiveBufferBytes;
            int actualRcvBuf = _udp.Client.ReceiveBufferSize;
            int effectiveRcvBuf = OperatingSystem.IsLinux() ? actualRcvBuf / 2 : actualRcvBuf;
            UdpEndpoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
            _logger.LogInformation("NetFlow UDP listener bound to {Endpoint} (SO_RCVBUF={ReceiveBufferBytes} bytes).", UdpEndpoint, actualRcvBuf);
            if (effectiveRcvBuf < UdpReceiveBufferBytes)
            {
                _logger.LogWarning(
                    "NetFlow UDP SO_RCVBUF is capped at {Actual} bytes (requested {Requested} bytes); raise net.core.rmem_max on the host if kernel UDP drops occur under bursts.",
                    effectiveRcvBuf, UdpReceiveBufferBytes);
            }
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var receiveCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var receiveTask = ReceiveUdpAsync(receiveCts.Token);
        var consumer = ConsumeAsync(_drainCts.Token);
        _consumerTask = consumer;

        Exception? receiveFault = null;
        try
        {
            await Task.WhenAny(receiveTask, consumer).ConfigureAwait(false);
        }
        finally
        {
            await receiveCts.CancelAsync().ConfigureAwait(false);
            try
            {
                await receiveTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (receiveCts.IsCancellationRequested)
            {
            }
            catch (Exception ex)
            {
                receiveFault = ex;
            }

            _queue.Writer.TryComplete();

            try
            {
                await consumer.WaitAsync(ShutdownDrainTimeout, CancellationToken.None).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                await _drainCts.CancelAsync().ConfigureAwait(false);
                DrainUnstartedQueuedItems();
            }
            catch (OperationCanceledException) when (_drainCts.IsCancellationRequested)
            {
                DrainUnstartedQueuedItems();
            }
        }

        if (receiveFault != null)
        {
            ExceptionDispatchInfo.Throw(receiveFault);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        _udp?.Dispose();
    }

    public override void Dispose()
    {
        var consumer = _consumerTask;
        if (consumer != null && !consumer.IsCompleted)
        {
            _ = consumer.ContinueWith(
                t =>
                {
                    _ = t.Exception;
                    DisposeDrainCtsOnce();
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
        else
        {
            DisposeDrainCtsOnce();
        }

        _udp?.Dispose();
        base.Dispose();
    }

    private void DisposeDrainCtsOnce()
    {
        if (Interlocked.Exchange(ref _drainCtsDisposed, 1) == 0)
        {
            _drainCts.Dispose();
        }
    }

    private void DrainUnstartedQueuedItems()
    {
        long left = 0;
        long abortedBytes = 0;
        while (_queue.Reader.TryRead(out var dropped))
        {
            left++;
            abortedBytes += dropped.Payload.Length;
        }

        if (abortedBytes > 0)
        {
            _byteBudget.Release(abortedBytes);
        }

        if (left > 0)
        {
            long aborted = Interlocked.Add(ref _abortedOnShutdown, left);
            _logger.LogWarning(
                "NetFlow shutdown drain exceeded {Timeout}s; {Aborted} queued items were not ingested.",
                ShutdownDrainTimeout.TotalSeconds,
                aborted);
        }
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
                    catch (SocketException ex) when (stoppingToken.IsCancellationRequested)
                    {
                        _ = ex;
                        return;
                    }
                    catch (SocketException ex)
                    {
                        _logger.LogDebug(ex, "NetFlow UDP poll error.");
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
                        catch (SocketException ex) when (stoppingToken.IsCancellationRequested)
                        {
                            _ = ex;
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
                            _logger.LogDebug(ex, "NetFlow UDP receive error.");
                            break;
                        }

                        if (received <= 0)
                        {
                            continue;
                        }

                        Interlocked.Increment(ref _receivedPackets);

                        if (received > _options.MaxDatagramBytes)
                        {
                            RecordDrop("oversized datagram");
                            continue;
                        }

                        var payload = buffer.AsSpan(0, received).ToArray();
                        var peer = ResolvePeerAddress(remoteAddress, cachedIpBytes, ref cachedIpLen, ref cachedScopeId, ref cachedPeer);
                        if (!TryEnqueueUdp(payload, peer))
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
            Name = "tum-netflow-udp-rx",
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
        ref IPAddress cachedPeer)
    {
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
        var batch = new List<QueuedNetFlowDatagram>(IngestBatchSize);
        while (await _queue.Reader.WaitToReadAsync(drainToken).ConfigureAwait(false))
        {
            batch.Clear();
            long batchBytes = 0;
            while (batch.Count < IngestBatchSize && _queue.Reader.TryRead(out var datagram))
            {
                batch.Add(datagram);
                batchBytes += datagram.Payload.Length;
            }

            if (batchBytes > 0)
            {
                _byteBudget.Release(batchBytes);
            }

            var entries = new List<TumLogEntry>(batch.Count);
            var peers = new List<IPAddress>(batch.Count);

            foreach (var datagram in batch)
            {
                var parseResult = NetFlowParser.Parse(datagram.Payload, datagram.Peer, _templateCache, _options);
                if (!parseResult.Success)
                {
                    long malformed = Interlocked.Increment(ref _malformedPackets);
                    if (malformed == 1 || malformed % 1000 == 0)
                    {
                        _logger.LogWarning(
                            "Rejected malformed NetFlow/IPFIX datagram from {Peer} ({ErrorCode}: {ErrorMessage}); {Malformed} total.",
                            datagram.Peer,
                            parseResult.ErrorCode,
                            parseResult.ErrorMessage,
                            malformed);
                    }
                    continue;
                }

                for (int i = 0; i < parseResult.Entries.Count; i++)
                {
                    entries.Add(parseResult.Entries[i]);
                    peers.Add(datagram.Peer);
                }
            }

            if (entries.Count == 0)
            {
                continue;
            }

            int pending = entries.Count;
            try
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var pipeline = scope.ServiceProvider.GetRequiredService<IEventIngestionPipeline>();

                drainToken.ThrowIfCancellationRequested();

                foreach (var (tenant, indexes) in TenantRuns(entries.Count, i => TenantFor(peers[i])))
                {
                    drainToken.ThrowIfCancellationRequested();
                    pending -= indexes.Count;

                    using var tenantScope = TenantScope.Use(tenant);
                    var tenantBatch = new List<TumLogEntry>(indexes.Count);
                    for (int i = 0; i < indexes.Count; i++)
                    {
                        tenantBatch.Add(entries[indexes[i]]);
                    }

                    var results = await pipeline.IngestBatchAsync(tenantBatch, drainToken).ConfigureAwait(false);
                    for (int r = 0; r < results.Count; r++)
                    {
                        if (results[r].Error is not { } error)
                        {
                            Interlocked.Increment(ref _ingestedFlows);
                            continue;
                        }

                        if (results[r].SealedEntry is { } sealedEntry)
                        {
                            if (await TryResumeSealedAsync(pipeline, tenantBatch[r], sealedEntry, peers[indexes[r]], error, drainToken).ConfigureAwait(false))
                            {
                                Interlocked.Increment(ref _ingestedFlows);
                            }
                            else
                            {
                                Interlocked.Increment(ref _unprocessedSealedMessages);
                            }
                        }
                        else
                        {
                            Interlocked.Increment(ref _failedSeals);
                            _logger.LogError(error, "Failed to ingest NetFlow event from {Peer} before sealing in ledger.", peers[indexes[r]]);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (drainToken.IsCancellationRequested)
            {
                if (pending > 0)
                {
                    Interlocked.Add(ref _abortedOnShutdown, pending);
                }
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
                "NetFlow event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal processing could not finish before shutdown drain.",
                sealedEntry.LogId,
                peer);
            return false;
        }

        try
        {
            await pipeline.ResumeSealedAsync(rawEntry, sealedEntry, drainToken).ConfigureAwait(false);
            _logger.LogWarning(
                initialError,
                "Recovered post-seal processing for sealed NetFlow event {LogId} from {Peer} via ResumeSealedAsync.",
                sealedEntry.LogId,
                peer);
            return true;
        }
        catch (Exception resumeError)
        {
            _logger.LogError(
                resumeError,
                "NetFlow event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal resume failed.",
                sealedEntry.LogId,
                peer);
            return false;
        }
    }

    private bool TryEnqueueUdp(byte[] payload, IPAddress peer)
    {
        long bytes = payload.Length;
        if (!_byteBudget.TryAcquire(bytes))
        {
            return false;
        }

        if (_queue.Writer.TryWrite(new QueuedNetFlowDatagram(payload, peer)))
        {
            return true;
        }

        _byteBudget.Release(bytes);
        return false;
    }

    private void RecordDrop(string reason)
    {
        long dropped = Interlocked.Increment(ref _droppedPackets);
        if (dropped == 1 || dropped % 1000 == 0)
        {
            _logger.LogWarning("Dropped NetFlow UDP datagram ({Reason}); {Dropped} dropped in total.", reason, dropped);
        }
    }

    private readonly record struct QueuedNetFlowDatagram(byte[] Payload, IPAddress Peer);

    /// <summary>
    /// Byte budget bounding queued NetFlow datagram payloads. Rejects datagrams exceeding the remaining
    /// budget even when the queue is empty (<c>bytes &gt; limit - used</c>).
    /// </summary>
    private sealed class QueueByteBudget
    {
        private readonly long _limit;
        private readonly object _gate = new();
        private long _used;

        public QueueByteBudget(long limit) => _limit = Math.Max(1, limit);

        public bool TryAcquire(long bytes)
        {
            if (bytes <= 0)
            {
                return false;
            }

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
