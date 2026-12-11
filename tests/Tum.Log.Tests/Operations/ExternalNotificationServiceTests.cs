// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests.Operations;

public sealed class ExternalNotificationServiceTests : IDisposable
{
    private readonly string _tempDir;

    private static readonly string[] CriticalSeverityFilter = { "Critical" };
    private static readonly string[] HighCriticalSeverityFilter = { "Critical", "High" };
    private static readonly string[] LowSeverityFilter = { "Low" };
    private static readonly string[] SqliRuleTagFilter = { "sigma-sqli-001" };
    private static readonly string[] SocEmailRecipients = { "soc@example.com" };
    private static readonly string[] OncallEmailRecipients = { "oncall@example.com" };

    public ExternalNotificationServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"tum-extnotif-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, int, HttpResponseMessage> _handler;
        private int _calls;

        public List<(Uri? Uri, Dictionary<string, string> Headers, string Body)> Requests { get; } = new();

        public StubHttpHandler(Func<HttpRequestMessage, string, int, HttpResponseMessage> handler)
            => _handler = handler;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            int call = Interlocked.Increment(ref _calls);
            string body = request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : string.Empty;
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in request.Headers)
            {
                headers[h.Key] = string.Join(",", h.Value);
            }

            lock (Requests)
            {
                Requests.Add((request.RequestUri, headers, body));
            }
            return _handler(request, body, call);
        }
    }

    private sealed class StubSmtpClient : ISmtpDeliveryClient
    {
        public List<(string Host, int Port, string From, IReadOnlyList<string> To, string Subject, string Body)> Sent { get; } = new();

        public Task SendAsync(
            string host,
            int port,
            bool useTls,
            string? username,
            string? password,
            string fromAddress,
            IReadOnlyList<string> toAddresses,
            string subject,
            string body,
            CancellationToken cancellationToken)
        {
            Sent.Add((host, port, fromAddress, toAddresses, subject, body));
            return Task.CompletedTask;
        }
    }

    private AlertChannelManagerService CreateChannelManager(
        HttpMessageHandler handler,
        ExternalNotificationOptions? options = null,
        ISmtpDeliveryClient? smtpClient = null)
    {
        return new AlertChannelManagerService(
            new TumLogOptions { StorageDirectory = _tempDir },
            new HttpClient(handler),
            logger: null,
            controlPlaneStore: null,
            notificationOptions: Options.Create(options ?? new ExternalNotificationOptions()),
            smtpClient: smtpClient);
    }

    [Theory]
    [InlineData("http://localhost:8080/hook")]
    [InlineData("http://127.0.0.1:9000/hook")]
    [InlineData("https://10.0.0.5/hook")]
    [InlineData("https://192.168.1.10/hook")]
    [InlineData("https://172.16.0.1/hook")]
    public void CreateChannel_BlocksPrivateAndLoopbackIpsByDefault_AndAllowsWhenAllowlisted(string url)
    {
        var handler = new StubHttpHandler((_, _, _) => new HttpResponseMessage(HttpStatusCode.OK));
        var mgr = CreateChannelManager(handler);

        var (blocked, err) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Internal Hook",
            Type = "webhook",
            EndpointUrl = url
        });

        Assert.Null(blocked);
        Assert.NotNull(err);
        Assert.Contains("SSRF", err, StringComparison.OrdinalIgnoreCase);

        // Allowlist permits explicitly approved host
        string host = new Uri(url).DnsSafeHost;
        var allowMgr = CreateChannelManager(handler, new ExternalNotificationOptions
        {
            BlockPrivateIps = true,
            AllowedHosts = new List<string> { host }
        });

        var (allowed, allowErr) = allowMgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Allowlisted Hook",
            Type = "webhook",
            EndpointUrl = url
        });

        Assert.Null(allowErr);
        Assert.NotNull(allowed);
    }

    [Fact]
    public async Task DispatchAsync_RoutesBySeverityAndRule_RedactsPiiAndSecrets_AndSignsHmacWebhook()
    {
        var handler = new StubHttpHandler((_, _, _) => new HttpResponseMessage(HttpStatusCode.OK));
        var smtp = new StubSmtpClient();
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_tempDir, "worm") });
        var opts = new ExternalNotificationOptions { InitialBackoffMs = 0, MaxRetries = 3 };
        var mgr = CreateChannelManager(handler, opts);

        const string secret = "super-secret-hmac-signing-key-32chars-min";

        // 1. Signed Webhook (Critical only, sigma-sqli-001)
        var (wh, whErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "SOC Webhook",
            Type = "webhook",
            EndpointUrl = "https://siem-webhook.example.com/ingest",
            MinRiskScore = 80,
            SeverityFilter = CriticalSeverityFilter,
            RuleTagFilter = SqliRuleTagFilter,
            SigningSecret = secret
        });
        Assert.Null(whErr);
        Assert.True(wh!.HasSigningSecret);

        // 2. MS Teams (High/Critical)
        var (teams, tErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "SecOps Teams",
            Type = "msteams",
            EndpointUrl = "https://outlook.office.com/webhook/abc",
            MinRiskScore = 70,
            SeverityFilter = HighCriticalSeverityFilter
        });
        Assert.Null(tErr);
        Assert.Equal(AlertChannelTypes.Teams, teams!.Type);

        // 3. SMTP Email (Low only -> should NOT match Critical alert)
        var (email, eErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Low Sev Digest",
            Type = "email",
            MinRiskScore = 10,
            SeverityFilter = LowSeverityFilter,
            SmtpHost = "smtp.example.com",
            SmtpPort = 587,
            SmtpFromAddress = "siem@example.com",
            SmtpToAddresses = SocEmailRecipients
        });
        Assert.Null(eErr);
        Assert.Equal(AlertChannelTypes.Email, email!.Type);

        // 4. Slack (Critical, matching rule)
        var (slack, sErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "SOC Slack",
            Type = "slack",
            EndpointUrl = "https://hooks.slack.com/services/T00/B00/XXX",
            MinRiskScore = 80
        });
        Assert.Null(sErr);

        var svc = new ExternalNotificationService(
            mgr,
            httpClientFactory: null,
            directHttpClient: new HttpClient(handler),
            smtpClient: smtp,
            wormStorage: worm,
            options: Options.Create(opts));

        var alert = new AlertNotification
        {
            AlertId = "alt-001",
            Title = "SQLi with token sk-1234567890abcdefghijklmnop",
            Description = "Citizen ID 1100501234567 leaked with Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            RiskScore = 92,
            SeverityBand = RiskSeverityBand.Critical,
            ClientIp = "203.0.113.5",
            MatchedRules = new List<SigmaMatchResult>
            {
                new() { RuleId = "sigma-sqli-001", RuleTitle = "SQL Injection" }
            }
        };

        int delivered = await svc.DispatchAsync("default", alert);
        Assert.Equal(3, delivered); // Webhook + Teams + Slack; Email filtered out by SeverityFilter
        Assert.Empty(smtp.Sent);
        Assert.Equal(3, handler.Requests.Count);

        // Verify PII & secret redaction across all 3 HTTP payloads
        foreach (var req in handler.Requests)
        {
            Assert.DoesNotContain("sk-1234567890abcdefghijklmnop", req.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("1100501234567", req.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", req.Body, StringComparison.Ordinal);
        }

        // Verify HMAC-SHA256 signature on webhook request
        var whReq = handler.Requests.First(r => r.Uri!.Host == "siem-webhook.example.com");
        Assert.True(whReq.Headers.TryGetValue("X-Tum-Timestamp", out string? tsStr));
        Assert.True(whReq.Headers.TryGetValue("X-Tum-Signature", out string? sig));
        Assert.True(whReq.Headers.ContainsKey("X-Tum-Delivery"));
        string expectedSig = AlertChannelManagerService.SignHmacSha256(secret, long.Parse(tsStr!), whReq.Body);
        Assert.True(CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expectedSig),
            Encoding.ASCII.GetBytes(sig!)));

        // Verify delivery audit records + WORM ledger entries
        var deliveries = svc.GetRecentDeliveries("default");
        Assert.Equal(3, deliveries.Count);
        Assert.All(deliveries, d => Assert.True(d.Succeeded));

        var wormEntries = await worm.GetRecentEntriesAsync(count: 10);
        Assert.Equal(3, wormEntries.Count);
        Assert.All(wormEntries, e => Assert.Equal("NOTIFICATION_DELIVERY", e.StandardAction));
    }

    [Fact]
    public async Task DispatchAsync_AnUnresponsiveChannelDoesNotKeepLaterChannelsFromTheAlert()
    {
        var handler = new HangingHttpHandler(host => host == "slow.example.com");
        var opts = new ExternalNotificationOptions { InitialBackoffMs = 0, MaxRetries = 5, TimeoutSeconds = 60 };
        var mgr = CreateChannelManager(handler, opts);
        mgr.CreateChannel(new CreateAlertChannelRequest { Name = "Slow", Type = "webhook", EndpointUrl = "https://slow.example.com/hook" });
        mgr.CreateChannel(new CreateAlertChannelRequest { Name = "Healthy", Type = "webhook", EndpointUrl = "https://healthy.example.com/hook" });

        var svc = new ExternalNotificationService(
            mgr,
            httpClientFactory: null,
            directHttpClient: new HttpClient(handler),
            smtpClient: new StubSmtpClient(),
            wormStorage: null,
            options: Options.Create(opts));

        // The caller's deadline ends long before the slow channel would give up.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        int delivered = await svc.DispatchAsync("default", new AlertNotification
        {
            AlertId = "alt-slow",
            Title = "Breach",
            RiskScore = 90,
            SeverityBand = RiskSeverityBand.Critical
        }, deadline.Token);

        Assert.Equal(1, delivered);
        Assert.Contains(handler.Hosts, h => h == "healthy.example.com");
        Assert.Contains(svc.GetRecentDeliveries("default"), d => d.Succeeded);

        // With no destination accepting the alert, the cancellation still reaches the caller.
        var allHang = new HangingHttpHandler(_ => true);
        var slowSvc = new ExternalNotificationService(mgr, null, new HttpClient(allHang), new StubSmtpClient(), null, Options.Create(opts));
        using var shortDeadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slowSvc.DispatchAsync("default", new AlertNotification
        {
            AlertId = "alt-slow-only",
            Title = "Breach",
            RiskScore = 90,
            SeverityBand = RiskSeverityBand.Critical
        }, shortDeadline.Token));
    }

    private sealed class HangingHttpHandler(Func<string, bool> hangs) : HttpMessageHandler
    {
        private readonly List<string> _hosts = new();

        public IReadOnlyList<string> Hosts
        {
            get
            {
                lock (_hosts)
                {
                    return _hosts.ToList();
                }
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string host = request.RequestUri!.Host;
            lock (_hosts)
            {
                _hosts.Add(host);
            }

            if (hangs(host))
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task DispatchAsync_RetriesTransientFailuresWithBackoff_AndDeliversEmail()
    {
        var handler = new StubHttpHandler((_, _, attempt) =>
            attempt < 3
                ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(HttpStatusCode.OK));
        var smtp = new StubSmtpClient();
        var opts = new ExternalNotificationOptions { InitialBackoffMs = 1, MaxRetries = 3 };
        var mgr = CreateChannelManager(handler, opts);

        mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Flaky Webhook",
            Type = "webhook",
            EndpointUrl = "https://hooks.example.com/flaky",
            MinRiskScore = 50
        });

        mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "SOC Email",
            Type = "email",
            MinRiskScore = 50,
            SmtpHost = "smtp.example.com",
            SmtpPort = 587,
            SmtpFromAddress = "siem@example.com",
            SmtpToAddresses = OncallEmailRecipients
        });

        var svc = new ExternalNotificationService(
            mgr,
            httpClientFactory: null,
            directHttpClient: new HttpClient(handler),
            smtpClient: smtp,
            wormStorage: null,
            options: Options.Create(opts));

        int delivered = await svc.DispatchAsync("default", new AlertNotification
        {
            AlertId = "alt-retry",
            Title = "Brute Force",
            Description = "Failed logins",
            RiskScore = 75,
            SeverityBand = RiskSeverityBand.High
        });

        Assert.Equal(2, delivered);
        Assert.Equal(3, handler.Requests.Count);
        Assert.Single(smtp.Sent);

        var deliveries = svc.GetRecentDeliveries("default");
        var whAudit = deliveries.First(d => d.ChannelType == AlertChannelTypes.Webhook);
        Assert.Equal(3, whAudit.AttemptCount);
        Assert.True(whAudit.Succeeded);
    }

    private sealed class NoOpDispatcher : Tum.Trust.Security.Core.Interfaces.Logging.IAlertDispatcher
    {
        public int Calls { get; private set; }
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(0);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task AlertsController_GetRecentDeliveries_And_ExternalDispatcher_WorkEndToEnd()
    {
        var handler = new StubHttpHandler((_, _, _) => new HttpResponseMessage(HttpStatusCode.OK));
        var smtp = new StubSmtpClient();
        var mgr = CreateChannelManager(handler);

        // Discord + UpdateChannel + TestChannelAsync coverage
        var (discord, dErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Discord SOC",
            Type = "discord",
            EndpointUrl = "https://discord.com/api/webhooks/1/abc",
            MinRiskScore = 50
        });
        Assert.Null(dErr);

        var (updated, uErr) = mgr.UpdateChannel(discord!.Id, new UpdateAlertChannelRequest
        {
            Type = "teams",
            EndpointUrl = "https://outlook.office.com/webhook/xyz",
            SeverityFilter = HighCriticalSeverityFilter,
            SigningSecret = "another-super-secret-hmac-key-32chars"
        });
        Assert.Null(uErr);
        Assert.Equal(AlertChannelTypes.Teams, updated!.Type);
        Assert.True(updated.HasSigningSecret);

        var (testRes, testErr) = await mgr.TestChannelAsync(updated.Id);
        Assert.Null(testErr);
        Assert.True(testRes!.Success);

        var svc = new ExternalNotificationService(
            mgr,
            httpClientFactory: null,
            directHttpClient: new HttpClient(handler),
            smtpClient: smtp);

        var inner = new NoOpDispatcher();
        await using var dispatcher = new ExternalNotificationDispatcher(inner, svc);
        int count = await dispatcher.DispatchAlertAsync(new AlertNotification
        {
            AlertId = "alt-disp-1",
            Title = "Privilege Escalation",
            Description = "sudo abuse",
            RiskScore = 85,
            SeverityBand = RiskSeverityBand.High
        });
        Assert.Equal(1, count);
        Assert.Equal(1, inner.Calls);

        // 503 when external notifications not configured
        var unconfigured = new AlertsController(mgr);
        Assert.Equal(503, Assert.IsType<ObjectResult>(unconfigured.GetRecentDeliveries()).StatusCode);

        // 200 when configured
        var controller = new AlertsController(mgr, externalNotifications: svc)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        var ok = Assert.IsType<OkObjectResult>(controller.GetRecentDeliveries());
        var body = Assert.IsType<NotificationDeliveryListResponse>(ok.Value);
        Assert.Equal(1, body.TotalCount);
    }

    [Fact]
    public async Task ValidationAndEdgeCases_CoverSmtpSsrfAndFilterBranches()
    {
        var handler = new StubHttpHandler((_, _, _) => new HttpResponseMessage(HttpStatusCode.BadRequest));
        var mgr = CreateChannelManager(handler, new ExternalNotificationOptions
        {
            BlockPrivateIps = true,
            AllowedHosts = new List<string> { "*.trusted.example" }
        }, smtpClient: new StubSmtpClient());

        // Wildcard allowlist match vs non-allowlist reject
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Trusted Wildcard",
            Type = "webhook",
            EndpointUrl = "https://hooks.trusted.example/a"
        }).Channel);
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Untrusted",
            Type = "webhook",
            EndpointUrl = "https://other.example/a"
        }).Error);

        // Short signing secret rejected
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Short Secret",
            Type = "webhook",
            EndpointUrl = "https://hooks.trusted.example/b",
            SigningSecret = "too-short"
        }).Error);

        // SMTP validation errors (missing host, invalid port, bad from, missing recipients)
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest { Name = "e1", Type = "email" }).Error);
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest { Name = "e2", Type = "email", SmtpHost = "smtp.trusted.example", SmtpPort = 99999 }).Error);
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest { Name = "e3", Type = "email", SmtpHost = "smtp.trusted.example", SmtpFromAddress = "bad" }).Error);
        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest { Name = "e4", Type = "email", SmtpHost = "smtp.trusted.example", SmtpFromAddress = "a@b.com" }).Error);

        // Valid SMTP + TestChannelAsync validation
        var (smtpCh, smtpErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Valid SMTP",
            Type = "smtp",
            SmtpHost = "smtp.trusted.example",
            SmtpPort = 587,
            SmtpFromAddress = "siem@b.com",
            SmtpToAddresses = SocEmailRecipients,
            RuleTagFilter = SqliRuleTagFilter
        });
        Assert.Null(smtpErr);
        var (smtpTest, _) = await mgr.TestChannelAsync(smtpCh!.Id);
        Assert.True(smtpTest!.Success);

        // Non-retryable 400 HTTP response + RuleTagFilter mismatch
        var svc = new ExternalNotificationService(mgr, directHttpClient: new HttpClient(handler), smtpClient: new StubSmtpClient());
        int delivered = await svc.DispatchAsync("default", new AlertNotification
        {
            AlertId = "alt-400",
            Title = "Test",
            Description = "Test",
            RiskScore = 90,
            SeverityBand = RiskSeverityBand.Critical
        });
        Assert.Equal(0, delivered);
        Assert.Single(svc.GetRecentDeliveries("default"));

        // Private/loopback IPv6/IPv4 helpers
        Assert.True(Tum.Siem.Infrastructure.OutboundHttpSecurity.IsPrivateOrLoopbackAddress(IPAddress.IPv6Loopback));
        Assert.True(Tum.Siem.Infrastructure.OutboundHttpSecurity.IsPrivateOrLoopbackAddress(IPAddress.Parse("fc00::1")));
        Assert.True(Tum.Siem.Infrastructure.OutboundHttpSecurity.IsPrivateOrLoopbackAddress(IPAddress.Parse("100.64.0.1")));
        Assert.False(Tum.Siem.Infrastructure.OutboundHttpSecurity.IsPrivateOrLoopbackAddress(IPAddress.Parse("8.8.8.8")));

        // SystemNetSmtpDeliveryClient fails closed when useTls is false
        var realSmtp = new SystemNetSmtpDeliveryClient();
        await Assert.ThrowsAsync<InvalidOperationException>(() => realSmtp.SendAsync(
            "smtp.example.com", 25, false, null, null, "a@b.com", SocEmailRecipients, "subj", "body", CancellationToken.None));
    }

    private sealed class ThrowingSmtpClient : ISmtpDeliveryClient
    {
        private readonly Exception _ex;
        public ThrowingSmtpClient(Exception ex) => _ex = ex;
        public Task SendAsync(
            string host, int port, bool useTls, string? username, string? password,
            string fromAddress, IReadOnlyList<string> toAddresses, string subject, string body,
            CancellationToken cancellationToken) => throw _ex;
    }

    [Fact]
    public async Task SmtpDeliveryAndChannelManager_CoverSsrfUpdateAndFailureBranches()
    {
        var restrictedSmtp = new SystemNetSmtpDeliveryClient(new ExternalNotificationOptions
        {
            BlockPrivateIps = true,
            AllowedHosts = new List<string> { "smtp.trusted.example" }
        });

        await Assert.ThrowsAsync<InvalidOperationException>(() => restrictedSmtp.SendAsync(
            "169.254.169.254", 587, true, null, null, "a@b.com", SocEmailRecipients, "s", "b", CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => restrictedSmtp.SendAsync(
            "smtp.untrusted.example", 587, true, null, null, "a@b.com", SocEmailRecipients, "s", "b", CancellationToken.None));

        var privateBlockedSmtp = new SystemNetSmtpDeliveryClient(new ExternalNotificationOptions { BlockPrivateIps = true });
        await Assert.ThrowsAsync<InvalidOperationException>(() => privateBlockedSmtp.SendAsync(
            "10.0.0.5", 587, true, null, null, "a@b.com", SocEmailRecipients, "s", "b", CancellationToken.None));

        // Exercise SmtpClient construction, credentials, recipients, and SendMailAsync against ephemeral closed port
        var openSmtp = new SystemNetSmtpDeliveryClient(new ExternalNotificationOptions { BlockPrivateIps = false });
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        await Assert.ThrowsAnyAsync<Exception>(() => openSmtp.SendAsync(
            "127.0.0.1", port, true, "user", "pass", "a@b.com", SocEmailRecipients, "subj", "body", CancellationToken.None));

        // Manager error branches: unsupported type, short secret on update, SMTP update, and failing TestChannelAsync
        var handler = new StubHttpHandler((_, _, _) => new HttpResponseMessage(HttpStatusCode.OK));
        var mgr = CreateChannelManager(handler, new ExternalNotificationOptions { BlockPrivateIps = false }, smtpClient: new ThrowingSmtpClient(new InvalidOperationException("SMTP down")));

        Assert.NotNull(mgr.CreateChannel(new CreateAlertChannelRequest { Name = "Bad", Type = "irc", EndpointUrl = "https://example.com" }).Error);
        var (ch, err) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Email Ch",
            Type = "email",
            SmtpHost = "smtp.example.com",
            SmtpPort = 587,
            SmtpFromAddress = "siem@example.com",
            SmtpToAddresses = SocEmailRecipients
        });
        Assert.Null(err);
        Assert.NotNull(mgr.UpdateChannel(ch!.Id, new UpdateAlertChannelRequest { Type = "irc" }).Error);
        Assert.NotNull(mgr.UpdateChannel(ch.Id, new UpdateAlertChannelRequest { SigningSecret = "short" }).Error);
        var (updatedSmtp, updErr) = mgr.UpdateChannel(ch.Id, new UpdateAlertChannelRequest { SmtpPort = 465, SmtpUseTls = true });
        Assert.Null(updErr);
        Assert.Equal(465, updatedSmtp!.SmtpPort);

        var (failTest, _) = await mgr.TestChannelAsync(ch.Id);
        Assert.False(failTest!.Success);
        Assert.Contains("SMTP down", failTest.Message, StringComparison.Ordinal);

        // RuleTagFilter matching MitreTechniques
        var okMgr = CreateChannelManager(handler, new ExternalNotificationOptions(), smtpClient: new StubSmtpClient());
        okMgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "MITRE Filtered",
            Type = "slack",
            EndpointUrl = "https://hooks.slack.com/services/T/B/X",
            RuleTagFilter = SqliRuleTagFilter,
            MinRiskScore = 50
        });
        var svc = new ExternalNotificationService(okMgr, directHttpClient: new HttpClient(handler), smtpClient: new StubSmtpClient());
        int sent = await svc.DispatchAsync("default", new AlertNotification
        {
            AlertId = "alt-mitre-tag",
            Title = "SQL Injection",
            Description = "sqli",
            RiskScore = 80,
            SeverityBand = RiskSeverityBand.High,
            MitreTechniques = new List<string>(SqliRuleTagFilter)
        });
        Assert.True(sent >= 1);
    }
}
