// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

internal readonly record struct CidrRule(IPNetwork Range, string TenantId);

internal static class UdpListenerSupport
{
    public static List<CidrRule> ParseCidrs<TSource>(
        IEnumerable<TSource>? sources,
        Func<TSource, string?> cidrOf,
        Func<TSource, string?> tenantIdOf,
        string configSection)
    {
        var parsed = new List<CidrRule>();
        foreach (var source in sources ?? Enumerable.Empty<TSource>())
        {
            string? rawCidr = cidrOf(source);
            if (!IPNetwork.TryParse(rawCidr?.Trim(), out var range))
            {
                throw new InvalidOperationException($"{configSection}: '{rawCidr}' is not a CIDR range.");
            }

            string? rawTenant = tenantIdOf(source);
            string tenant = TenantIds.Normalize(rawTenant);
            if (!TenantIds.IsValid(tenant))
            {
                throw new InvalidOperationException($"{configSection}: '{rawTenant}' is not a valid tenant id.");
            }

            // Peers arrive as plain IPv4 (mapped ones are unmapped in ResolveTenantId), so ::ffff:a.b.c.d/n becomes a.b.c.d/(n-96).
            if (range.BaseAddress.IsIPv4MappedToIPv6 && range.PrefixLength >= 96)
            {
                range = new IPNetwork(range.BaseAddress.MapToIPv4(), range.PrefixLength - 96);
            }

            parsed.Add(new CidrRule(range, tenant));
        }

        return parsed.OrderByDescending(s => s.Range.PrefixLength).ToList();
    }

    public static string ResolveTenantId(IReadOnlyList<CidrRule> rules, IPAddress peer)
    {
        IPAddress address = peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer;
        foreach (var rule in rules)
        {
            if (rule.Range.Contains(address))
            {
                return rule.TenantId;
            }
        }

        return TenantIds.Default;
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

    public static IPAddress ResolvePeerAddress(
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

    public static (UdpClient Client, IPEndPoint Endpoint) BindUdpClient(
        IPAddress bindAddress,
        int port,
        int receiveBufferBytes,
        ILogger logger,
        string protocolName)
    {
        var udp = new UdpClient(new IPEndPoint(bindAddress, port));
        udp.Client.ReceiveBufferSize = receiveBufferBytes;
        int actualRcvBuf = udp.Client.ReceiveBufferSize;
        int effectiveRcvBuf = OperatingSystem.IsLinux() ? actualRcvBuf / 2 : actualRcvBuf;
        var endpoint = (IPEndPoint)udp.Client.LocalEndPoint!;
        logger.LogInformation("{Protocol} UDP listener bound to {Endpoint} (SO_RCVBUF={ReceiveBufferBytes} bytes).", protocolName, endpoint, actualRcvBuf);
        if (effectiveRcvBuf < receiveBufferBytes)
        {
            logger.LogWarning(
                "{Protocol} UDP SO_RCVBUF is capped at {Actual} bytes (requested {Requested} bytes); raise net.core.rmem_max on the host if kernel UDP drops occur under bursts.",
                protocolName, effectiveRcvBuf, receiveBufferBytes);
        }

        return (udp, endpoint);
    }

    public static Task RunUdpReceiveLoop(
        Socket socket,
        int maxDatagramBytes,
        Func<byte[], IPAddress, int, bool> tryEnqueue,
        Action<string> onDrop,
        Action onPacketReceived,
        ILogger logger,
        string protocolName,
        string threadName,
        CancellationToken stoppingToken)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var buffer = new byte[65_536];
                var remoteAddress = new SocketAddress(socket.AddressFamily);
                var cachedIpBytes = new byte[16];
                int cachedIpLen = -1;
                long cachedScopeId = -1;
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
                        logger.LogDebug(ex, "{Protocol} UDP poll error.", protocolName);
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
                            logger.LogDebug(ex, "{Protocol} UDP receive error.", protocolName);
                            break;
                        }

                        if (received <= 0)
                        {
                            continue;
                        }

                        onPacketReceived();

                        if (received > maxDatagramBytes)
                        {
                            onDrop("oversized datagram");
                            continue;
                        }

                        var peer = ResolvePeerAddress(remoteAddress, cachedIpBytes, ref cachedIpLen, ref cachedScopeId, ref cachedPeer, out int peerPort);
                        byte[] payload = buffer.AsSpan(0, received).ToArray();
                        if (!tryEnqueue(payload, peer, peerPort))
                        {
                            onDrop("queue full");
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
            Name = threadName,
            Priority = ThreadPriority.AboveNormal
        };

        thread.Start();
        return done.Task;
    }

    public static async Task<bool> TryResumeSealedAsync(
        IEventIngestionPipeline pipeline,
        TumLogEntry rawEntry,
        TumLogEntry sealedEntry,
        IPAddress peer,
        Exception initialError,
        ILogger logger,
        string protocolName,
        CancellationToken drainToken)
    {
        if (drainToken.IsCancellationRequested)
        {
            logger.LogError(
                initialError,
                "{Protocol} event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal processing could not finish before shutdown drain.",
                protocolName,
                sealedEntry.LogId,
                peer);
            return false;
        }

        try
        {
            await pipeline.ResumeSealedAsync(rawEntry, sealedEntry, drainToken).ConfigureAwait(false);
            logger.LogWarning(
                initialError,
                "Recovered post-seal processing for sealed {Protocol} event {LogId} from {Peer} via ResumeSealedAsync.",
                protocolName,
                sealedEntry.LogId,
                peer);
            return true;
        }
        catch (Exception resumeError)
        {
            logger.LogError(
                resumeError,
                "{Protocol} event {LogId} from {Peer} was sealed in the WORM ledger, but post-seal resume failed.",
                protocolName,
                sealedEntry.LogId,
                peer);
            return false;
        }
    }
}

/// <summary>
/// Byte budget bounding queued datagram/message payloads so large count capacities stay within a fixed memory ceiling.
/// </summary>
internal sealed class QueueByteBudget
{
    private readonly long _limit;
    private readonly object _gate = new();
    private long _used;
    private TaskCompletionSource _spaceAvailable = NewWaiter();

    public QueueByteBudget(long limit) => _limit = Math.Max(1, limit);

    public bool TryAcquire(long bytes, bool allowOversizedWhenEmpty = false)
    {
        lock (_gate)
        {
            if (bytes > _limit - _used && !(allowOversizedWhenEmpty && _used == 0))
            {
                return false;
            }

            _used += bytes;
            return true;
        }
    }

    public async ValueTask AcquireAsync(long bytes, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task wait;
            lock (_gate)
            {
                if (_used == 0 || bytes <= _limit - _used)
                {
                    _used += bytes;
                    return;
                }

                wait = _spaceAvailable.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public void Release(long bytes)
    {
        TaskCompletionSource toWake;
        lock (_gate)
        {
            _used = Math.Max(0, _used - bytes);
            toWake = _spaceAvailable;
            _spaceAvailable = NewWaiter();
        }

        toWake.TrySetResult();
    }

    private static TaskCompletionSource NewWaiter()
        => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
