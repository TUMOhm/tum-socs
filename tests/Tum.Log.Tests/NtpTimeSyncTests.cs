// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Infrastructure.Operations;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>SNTP clock check behind /api/status: honest synchronized / drift / failure reporting.</summary>
public sealed class NtpTimeSyncTests : IDisposable
{
    private readonly UdpClient _server = new(new IPEndPoint(IPAddress.Loopback, 0));
    private int Port => ((IPEndPoint)_server.Client.LocalEndPoint!).Port;

    public void Dispose() => _server.Dispose();

    /// <summary>Answers one request like an NTP server whose clock is <paramref name="offset"/> ahead of ours.</summary>
    private Task ServeOnceAsync(TimeSpan offset, byte stratum = 1, bool echoOriginate = true, byte mode = 4, byte leap = 0)
        => Task.Run(async () =>
        {
            var request = await _server.ReceiveAsync();
            var reply = new byte[48];
            reply[0] = (byte)((leap << 6) | 0x20 | mode);   // VN = 4
            reply[1] = stratum;
            if (echoOriginate)
            {
                Array.Copy(request.Buffer, 40, reply, 24, 8);
            }

            var serverNow = DateTimeOffset.UtcNow + offset;
            NtpTimeSyncService.WriteTimestamp(reply.AsSpan(32), serverNow);
            NtpTimeSyncService.WriteTimestamp(reply.AsSpan(40), serverNow);
            await _server.SendAsync(reply, reply.Length, request.RemoteEndPoint);
        });

    private NtpTimeSyncService Client(TimeSpan? timeout = null)
        => new("127.0.0.1", Port, maxDrift: TimeSpan.FromSeconds(1), timeout: timeout ?? TimeSpan.FromSeconds(3));

    [Fact]
    public async Task In_Tolerance_Clock_Against_A_Stratum_1_Server_Is_Synchronized()
    {
        var serve = ServeOnceAsync(TimeSpan.Zero);
        var result = await Client().CheckOnceAsync();
        await serve;

        Assert.True(result.Synchronized, result.Error);
        Assert.Equal(1, result.Stratum);
        Assert.InRange(Math.Abs(result.Offset!.Value.TotalMilliseconds), 0, 500);
    }

    [Fact]
    public async Task Drift_Beyond_Tolerance_Is_Measured_But_Not_Called_Synchronized()
    {
        var serve = ServeOnceAsync(TimeSpan.FromSeconds(5));
        var client = Client();
        var result = await client.CheckOnceAsync();
        await serve;

        Assert.False(result.Synchronized);
        Assert.InRange(result.Offset!.Value.TotalSeconds, 4.5, 5.5);
        Assert.Contains("exceeds", result.Error);
        Assert.Same(result, client.Current);
    }

    [Fact]
    public async Task Unsynchronized_Server_Stratum_Is_Not_Trusted()
    {
        var serve = ServeOnceAsync(TimeSpan.Zero, stratum: 0);
        var result = await Client().CheckOnceAsync();
        await serve;

        Assert.False(result.Synchronized);
        Assert.Contains("stratum", result.Error);
    }

    [Fact]
    public async Task Leap_Indicator_3_Means_Not_Synchronized()
    {
        var serve = ServeOnceAsync(TimeSpan.Zero, stratum: 2, leap: 3);
        var result = await Client().CheckOnceAsync();
        await serve;

        Assert.False(result.Synchronized);
        Assert.Contains("leap", result.Error);
    }

    [Fact]
    public async Task Unresolvable_Host_Reports_Failure_Without_Throwing()
    {
        var result = await new NtpTimeSyncService("0.0.0.0", Port, timeout: TimeSpan.FromSeconds(1)).CheckOnceAsync();

        Assert.False(result.Synchronized);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public async Task Reply_Not_Matching_Our_Request_Is_Rejected()
    {
        var serve = ServeOnceAsync(TimeSpan.Zero, echoOriginate: false);   // spoofed / stale reply
        var result = await Client().CheckOnceAsync();
        await serve;

        Assert.False(result.Synchronized);
        Assert.Null(result.Offset);
        Assert.Contains("failed", result.Error);
    }

    [Fact]
    public async Task Unreachable_Server_Reports_Failure_Without_Throwing()
    {
        var result = await Client(TimeSpan.FromMilliseconds(300)).CheckOnceAsync();   // nobody answers

        Assert.False(result.Synchronized);
        Assert.Null(result.Offset);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public async Task Pool_Falls_Back_To_Next_Reachable_Host_And_Reports_Responding_Server()
    {
        var serve = ServeOnceAsync(TimeSpan.Zero, stratum: 2);
        // 0.0.0.0 is unroutable/fails fast; 127.0.0.1 answers on Port.
        var result = await new NtpTimeSyncService("0.0.0.0, 127.0.0.1", Port, timeout: TimeSpan.FromSeconds(1)).CheckOnceAsync();
        await serve;

        Assert.True(result.Synchronized, result.Error);
        Assert.Equal("127.0.0.1", result.Server);
        Assert.Equal(2, result.Stratum);
    }

    [Fact]
    public void Ntp_Timestamps_Round_Trip()
    {
        var now = new DateTimeOffset(2026, 11, 29, 7, 30, 15, 250, TimeSpan.Zero);
        var buffer = new byte[8];
        NtpTimeSyncService.WriteTimestamp(buffer, now);
        Assert.InRange((NtpTimeSyncService.ReadTimestamp(buffer) - now).Duration().TotalMilliseconds, 0, 1);
    }
}
