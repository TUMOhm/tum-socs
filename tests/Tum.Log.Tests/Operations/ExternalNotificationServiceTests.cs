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
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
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

            Requests.Add((request.RequestUri, headers, body));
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
        ExternalNotificationOptions? options = null)
    {
        return new AlertChannelManagerService(
            new TumLogOptions { StorageDirectory = _tempDir },
            new HttpClient(handler),
            logger: null,
            controlPlaneStore: null,
            notificationOptions: Options.Create(options ?? new ExternalNotificationOptions()));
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
            SeverityFilter = new[] { "Critical" },
            RuleTagFilter = new[] { "sigma-sqli-001" },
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
            SeverityFilter = new[] { "Critical", "High" }
        });
        Assert.Null(tErr);
        Assert.Equal(AlertChannelTypes.Teams, teams!.Type);

        // 3. SMTP Email (Low only -> should NOT match Critical alert)
        var (email, eErr) = mgr.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "Low Sev Digest",
            Type = "email",
            MinRiskScore = 10,
            SeverityFilter = new[] { "Low" },
            SmtpHost = "smtp.example.com",
            SmtpPort = 587,
            SmtpFromAddress = "siem@example.com",
            SmtpToAddresses = new[] { "soc@example.com" }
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
            SmtpToAddresses = new[] { "oncall@example.com" }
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
}
