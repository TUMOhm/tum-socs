// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Periodically measures the local clock against <c>Siem:NtpServerHost</c> with a minimal SNTP client (RFC 4330) and
/// publishes the result for <c>/api/status</c>. WORM entries are timestamped with the local clock, so drift weakens
/// their forensic value. Policy: report, don't block. Ingestion continues when the clock is off or the server is
/// unreachable, and the status says so honestly (no "synchronized" claim without a recent, in-tolerance measurement).
/// </summary>
public sealed class NtpTimeSyncService : BackgroundService, ITimeSyncStatus
{
    public static readonly TimeSpan DefaultMaxDrift = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan DefaultInterval = TimeSpan.FromMinutes(5);
    private static readonly DateTime NtpEpoch = new(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly IReadOnlyList<string> _servers;
    private readonly int _port;
    private readonly TimeSpan _maxDrift;
    private readonly TimeSpan _interval;
    private readonly TimeSpan _timeout;
    private readonly TimeProvider _time;
    private readonly ILogger<NtpTimeSyncService> _logger;
    private volatile TimeSyncSnapshot? _current;

    public NtpTimeSyncService(
        string server,
        int port = 123,
        TimeSpan? maxDrift = null,
        TimeSpan? interval = null,
        TimeSpan? timeout = null,
        TimeProvider? timeProvider = null,
        ILogger<NtpTimeSyncService>? logger = null)
    {
        var parsed = string.IsNullOrWhiteSpace(server)
            ? Array.Empty<string>()
            : server.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parsed.Length == 0)
        {
            throw new ArgumentException("NTP server is required.", nameof(server));
        }

        _servers = parsed;
        _port = port;
        _maxDrift = maxDrift ?? DefaultMaxDrift;
        _interval = interval ?? DefaultInterval;
        _timeout = timeout ?? TimeSpan.FromSeconds(5);
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<NtpTimeSyncService>.Instance;
    }

    public TimeSyncSnapshot? Current => _current;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await CheckOnceAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await Task.Delay(_interval, _time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>Runs one SNTP exchange (trying configured pool hosts in order) and publishes the result.</summary>
    public async Task<TimeSyncSnapshot> CheckOnceAsync(CancellationToken cancellationToken = default)
    {
        TimeSyncSnapshot? snapshot = null;
        string? lastFailure = null;
        for (int i = 0; i < _servers.Count; i++)
        {
            string candidate = _servers[i];
            try
            {
                var (offset, stratum, leap) = await QueryAsync(candidate, cancellationToken).ConfigureAwait(false);
                string? problem = leap == 3
                    ? "server reported leap indicator 3 (clock not synchronized)"
                    : stratum is 0 or > 15
                    ? $"server reported unsynchronized stratum {stratum}"
                    : offset.Duration() > _maxDrift ? $"clock offset {offset.TotalMilliseconds:F0} ms exceeds {_maxDrift.TotalMilliseconds:F0} ms" : null;
                snapshot = new TimeSyncSnapshot(candidate, _time.GetUtcNow(), offset, stratum, problem == null, problem);
                if (problem != null)
                {
                    _logger.LogWarning("NTP check against {Server}: {Problem}.", candidate, problem);
                }

                break;
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or InvalidDataException or ArgumentException && !cancellationToken.IsCancellationRequested)
            {
                lastFailure = $"NTP query failed: {ex.GetType().Name}";
                _logger.LogWarning("NTP check against {Server} failed: {Reason}.", candidate, ex.GetType().Name);
            }
        }

        snapshot ??= new TimeSyncSnapshot(string.Join(", ", _servers), _time.GetUtcNow(), null, null, false, lastFailure ?? "NTP query failed.");
        _current = snapshot;
        return snapshot;
    }

    /// <summary>SNTP v4 client request; offset = ((T2 - T1) + (T3 - T4)) / 2 per RFC 4330.</summary>
    private async Task<(TimeSpan Offset, int Stratum, int Leap)> QueryAsync(string server, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);

        // WaitAsync bounds the lookup even where the resolver ignores cancellation (blocking getaddrinfo on Unix).
        var addresses = await Dns.GetHostAddressesAsync(server, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
        var address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses.First();
        using var udp = new UdpClient(address.AddressFamily);

        var request = new byte[48];
        request[0] = 0x23; // LI = 0, VN = 4, Mode = 3 (client)
        DateTimeOffset t1 = _time.GetUtcNow();
        WriteTimestamp(request.AsSpan(40), t1);   // transmit timestamp, echoed by the server as "originate"

        await udp.SendAsync(request, new IPEndPoint(address, _port), timeout.Token).ConfigureAwait(false);
        var reply = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
        DateTimeOffset t4 = _time.GetUtcNow();

        byte[] r = reply.Buffer;
        if (r.Length < 48 || (r[0] & 0x07) != 4 || !r.AsSpan(24, 8).SequenceEqual(request.AsSpan(40, 8)))
        {
            // Not a server reply to *this* request (wrong mode or originate mismatch): ignore it rather than trust it.
            throw new InvalidDataException("Unexpected NTP reply.");
        }

        DateTimeOffset t2 = ReadTimestamp(r.AsSpan(32)); // receive
        DateTimeOffset t3 = ReadTimestamp(r.AsSpan(40)); // transmit
        var offset = TimeSpan.FromTicks(((t2 - t1).Ticks + (t3 - t4).Ticks) / 2);
        return (offset, r[1], r[0] >> 6);
    }

    /// <summary>Writes an NTP 64-bit timestamp (seconds since 1900 + fraction), big-endian.</summary>
    public static void WriteTimestamp(Span<byte> destination, DateTimeOffset time)
    {
        double seconds = (time.UtcDateTime - NtpEpoch).TotalSeconds;
        uint whole = (uint)Math.Floor(seconds);
        uint fraction = (uint)((seconds - Math.Floor(seconds)) * 4294967296.0);
        BinaryPrimitives.WriteUInt32BigEndian(destination, whole);
        BinaryPrimitives.WriteUInt32BigEndian(destination[4..], fraction);
    }

    /// <summary>Reads an NTP 64-bit timestamp.</summary>
    public static DateTimeOffset ReadTimestamp(ReadOnlySpan<byte> source)
    {
        uint whole = BinaryPrimitives.ReadUInt32BigEndian(source);
        uint fraction = BinaryPrimitives.ReadUInt32BigEndian(source[4..]);
        double seconds = whole + (fraction / 4294967296.0);
        return new DateTimeOffset(NtpEpoch.AddSeconds(seconds), TimeSpan.Zero);
    }
}
