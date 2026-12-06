// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>CWE-441: the agent must never re-send X-Agent-Token to a redirect target.</summary>
public sealed class AgentRedirectGuardTests : IDisposable
{
    private const string Token = "agent-secret-token-ts19";

    /// <summary>Minimal local HTTP server that records the agent-token header of every request.</summary>
    private sealed class RecordingServer : IDisposable
    {
        private readonly HttpListener _listener;
        private readonly Func<HttpListenerContext, Task> _respond;
        private readonly CancellationTokenSource _stop = new();

        public RecordingServer(Func<HttpListenerContext, Task> respond)
        {
            _respond = respond;
            for (int attempt = 0; ; attempt++)
            {
                int port = FreePort();
                var candidate = new HttpListener();
                string url = $"http://localhost:{port}";
                candidate.Prefixes.Add(url + "/");
                try
                {
                    candidate.Start();
                    _listener = candidate;
                    BaseUrl = url;
                    break;
                }
                catch (HttpListenerException) when (attempt < 5)
                {
                    candidate.Close();
                }
            }
            _ = Task.Run(LoopAsync);
        }

        public string BaseUrl { get; }
        public ConcurrentQueue<string?> TokensSeen { get; } = new();

        private async Task LoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                HttpListenerContext context;
                try
                {
                    context = await _listener.GetContextAsync();
                }
                catch
                {
                    return; // listener stopped
                }

                TokensSeen.Enqueue(context.Request.Headers[SiemServerClient.AgentTokenHeaderName]);
                await _respond(context);
                context.Response.Close();
            }
        }

        private static int FreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Close();
        }
    }

    private readonly RecordingServer _attacker = new(ctx =>
    {
        ctx.Response.StatusCode = 200;
        return Task.CompletedTask;
    });

    private static AgentOptions Options(string serverUrl) => new()
    {
        ServerUrl = serverUrl,
        AgentId = "agent-ts19",
        AgentToken = Token,
        MaxRetryAttempts = 2,
        HttpTimeoutSeconds = 5
    };

    private static AgentHeartbeatPayload Heartbeat() => new();

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task Redirect_To_Another_Authority_Is_Refused_And_The_Token_Is_Never_Forwarded(int status)
    {
        using var configured = new RecordingServer(ctx =>
        {
            ctx.Response.StatusCode = status;
            ctx.Response.RedirectLocation = _attacker.BaseUrl + ctx.Request.Url!.PathAndQuery;
            return Task.CompletedTask;
        });

        using var client = new SiemServerClient(Options(configured.BaseUrl), initialBackoff: TimeSpan.FromMilliseconds(1));
        var result = await client.SendHeartbeatAsync(Heartbeat());

        Assert.False(result.Success);
        Assert.Equal(status, result.StatusCode);
        Assert.Contains("redirect", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(_attacker.TokensSeen);                       // the redirect target never got a request
        Assert.Single(configured.TokensSeen);                     // and a redirect is not retried
        Assert.True(configured.TokensSeen.TryPeek(out var sent) && sent == Token);
    }

    [Fact]
    public async Task Injected_Handler_That_Follows_Redirects_Is_Forced_Not_To_And_The_Token_Is_Never_Forwarded()
    {
        using var configured = new RecordingServer(ctx =>
        {
            ctx.Response.StatusCode = 307;
            ctx.Response.RedirectLocation = _attacker.BaseUrl + ctx.Request.Url!.PathAndQuery;
            return Task.CompletedTask;
        });

        // A caller-supplied handler with default (following) redirects, wrapped in a delegating handler: the client
        // must switch redirects off before the first send, so the token never reaches the redirect target.
        using var inner = new SocketsHttpHandler { AllowAutoRedirect = true };
        using var wrapped = new PassThroughHandler(inner);
        using var client = new SiemServerClient(Options(configured.BaseUrl), wrapped, initialBackoff: TimeSpan.FromMilliseconds(1));
        var result = await client.SendHeartbeatAsync(Heartbeat());

        Assert.False(result.Success);
        Assert.Equal(307, result.StatusCode);
        Assert.False(inner.AllowAutoRedirect);
        Assert.Empty(_attacker.TokensSeen);
        Assert.Single(configured.TokensSeen);
    }

    private sealed class PassThroughHandler(HttpMessageHandler inner) : DelegatingHandler(inner);

    [Fact]
    public async Task Redirect_With_A_Stalled_Body_Is_Refused_After_One_Attempt_Without_Waiting_For_The_Body()
    {
        using var configured = new RecordingServer(async ctx =>
        {
            ctx.Response.StatusCode = 307;
            ctx.Response.RedirectLocation = _attacker.BaseUrl + "/";
            ctx.Response.ContentLength64 = 1000;
            await ctx.Response.OutputStream.WriteAsync(new byte[10]);   // headers flushed, body never finished
            await ctx.Response.OutputStream.FlushAsync();
            await Task.Delay(TimeSpan.FromSeconds(10));
        });

        var options = Options(configured.BaseUrl);
        options.HttpTimeoutSeconds = 3;
        using var client = new SiemServerClient(options, initialBackoff: TimeSpan.FromMilliseconds(1));
        var started = DateTime.UtcNow;
        var result = await client.SendHeartbeatAsync(Heartbeat());

        Assert.Equal(307, result.StatusCode);
        Assert.Contains("redirect", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Single(configured.TokensSeen);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(5), "must not wait for the 10s body or retry");
    }

    [Fact]
    public async Task Normal_Response_From_The_Configured_Server_Still_Succeeds()
    {
        using var configured = new RecordingServer(ctx =>
        {
            ctx.Response.StatusCode = 200;
            return Task.CompletedTask;
        });

        using var client = new SiemServerClient(Options(configured.BaseUrl));
        var result = await client.SendHeartbeatAsync(Heartbeat());

        Assert.True(result.Success, result.ErrorMessage);
        Assert.True(configured.TokensSeen.TryPeek(out var sent) && sent == Token);
    }

    public void Dispose() => _attacker.Dispose();
}
