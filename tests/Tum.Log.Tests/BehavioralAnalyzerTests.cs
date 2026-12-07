// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Machine cadence, low-and-slow pacing and high-entropy payloads are flagged with explainable features.</summary>
public sealed class BehavioralAnalyzerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);

    private static TumLogEntry Event(string ip, DateTimeOffset at, string name = "HTTP.REQUEST", string payload = "GET /index.html 200")
        => new() { ClientIp = ip, TimestampUtc = at, EventName = name, PayloadSanitized = payload };

    private static List<BehavioralFinding> Feed(BehavioralAnalyzer a, IEnumerable<TumLogEntry> events)
        => events.SelectMany(a.Observe).ToList();

    [Fact]
    public void Uniform_Sub_Second_Requests_Are_Machine_Cadence_Reported_Once_Per_Episode()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var findings = Feed(analyzer, Enumerable.Range(0, 30).Select(i => Event("203.0.113.10", T0.AddMilliseconds(i * 400 + (i % 2) * 5))));

        var cadence = Assert.Single(findings, f => f.Kind == BehavioralFindingKinds.MachineCadence);
        Assert.Equal("203.0.113.10", cadence.Source);
        Assert.True(double.Parse(cadence.Features["coefficientOfVariation"], System.Globalization.CultureInfo.InvariantCulture) < 0.15);
        Assert.InRange(double.Parse(cadence.Features["meanGapMs"], System.Globalization.CultureInfo.InvariantCulture), 350, 450);
    }

    [Fact]
    public void Human_Paced_And_Jittery_Traffic_Is_Not_Machine_Cadence()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var rng = new Random(7);
        var at = T0;
        var events = Enumerable.Range(0, 40).Select(_ =>
        {
            at = at.AddMilliseconds(rng.Next(300, 6000));   // irregular, sometimes slower than a person reads
            return Event("10.0.0.20", at);
        });

        Assert.DoesNotContain(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.MachineCadence);
    }

    [Fact]
    public void Failures_Paced_Under_Burst_Thresholds_For_A_Day_Are_Low_And_Slow()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        // One failed login every 50 minutes: never 5 in 5 minutes, 20+ within 24 h.
        var findings = Feed(analyzer, Enumerable.Range(0, 24).Select(i => Event("198.51.100.30", T0.AddMinutes(i * 50), "AUTH.FAILED", "sshd: invalid password")));

        var slow = Assert.Single(findings, f => f.Kind == BehavioralFindingKinds.LowAndSlow);
        Assert.Equal("20", slow.Features["failures24h"]);
        Assert.True(int.Parse(slow.Features["maxInBurstWindow"], System.Globalization.CultureInfo.InvariantCulture) < 5);
    }

    [Fact]
    public void A_Burst_Is_Left_To_Sigma_And_Not_Reported_As_Low_And_Slow()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var burst = Enumerable.Range(0, 6).Select(i => Event("198.51.100.31", T0.AddSeconds(i * 20), "AUTH.FAILED"));
        var slowTail = Enumerable.Range(0, 30).Select(i => Event("198.51.100.31", T0.AddHours(1).AddMinutes(i * 40), "AUTH.FAILED"));

        Assert.DoesNotContain(Feed(analyzer, burst.Concat(slowTail)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Theory]
    [InlineData("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA")]
    [InlineData("GET /api/x?d=Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq HTTP/1.1")]
    public void Long_High_Entropy_Tokens_Are_Flagged_With_Their_Measurements(string payload)
    {
        var finding = Assert.Single(new BehavioralAnalyzer(Later).Observe(Event("203.0.113.40", T0, "PROCESS.START", payload)));

        Assert.Equal(BehavioralFindingKinds.HighEntropyPayload, finding.Kind);
        Assert.True(double.Parse(finding.Features["entropyBitsPerChar"], System.Globalization.CultureInfo.InvariantCulture) >= 4.5 || finding.Features["encoding"] != "none");
        Assert.True(int.Parse(finding.Features["tokenLength"], System.Globalization.CultureInfo.InvariantCulture) >= 24);
    }

    [Theory]
    [InlineData("GET /api/v1/customers/orders/history?page=2 HTTP/1.1 200")]
    [InlineData("User alice logged in successfully from desktop workstation-aaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("payload [REDACTED_SECRET] and [REDACTED_CREDENTIAL_WITH_A_LONG_MARKER_NAME]")]
    [InlineData("FIM.MODIFIED /etc/passwd sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    public void Ordinary_Payloads_Have_No_Entropy_Finding(string payload)
    {
        Assert.DoesNotContain(new BehavioralAnalyzer(Later).Observe(Event("10.0.0.41", T0, "HTTP.REQUEST", payload)),
            f => f.Kind == BehavioralFindingKinds.HighEntropyPayload);
    }

    [Fact]
    public async System.Threading.Tasks.Task Ingestion_Returns_And_Alerts_Behavioral_Findings()
    {
        string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "behavior_" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(dir);
        Microsoft.AspNetCore.Builder.WebApplication? app = null;
        try
        {
            var builder = Microsoft.AspNetCore.Builder.WebApplication.CreateBuilder();
            Microsoft.AspNetCore.Hosting.HostingAbstractionsWebHostBuilderExtensions.UseUrls(builder.WebHost, "http://127.0.0.1:0");
            Microsoft.Extensions.Configuration.MemoryConfigurationBuilderExtensions.AddInMemoryCollection(builder.Configuration, new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_behavior_test",
                ["Auth:SigningKey"] = "behavior-integration-signing-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "BehaviorAdmin!2026"
            });
            Tum.Siem.Server.Extensions.ServiceCollectionExtensions.AddSiemInfrastructure(builder.Services, builder.Configuration);
            var captured = new CapturingDispatcher();
            Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<Tum.Trust.Security.Core.Interfaces.Logging.IAlertDispatcher>(builder.Services, captured);
            Microsoft.Extensions.DependencyInjection.MvcCoreMvcCoreBuilderExtensions.AddApplicationPart(
                Microsoft.Extensions.DependencyInjection.MvcCoreServiceCollectionExtensions.AddMvcCore(builder.Services), typeof(Tum.Siem.Server.Controllers.LogsController).Assembly);
            app = builder.Build();
            Tum.Siem.Server.Extensions.WebApplicationExtensions.UseSiemPipeline(app);
            await app.StartAsync();

            using var client = new System.Net.Http.HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var login = await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<Tum.Siem.Application.Contracts.Identity.LoginResponse>(
                (await System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync(client, "/api/auth/login", new Tum.Siem.Application.Contracts.Identity.LoginRequest { Username = "admin", Password = "BehaviorAdmin!2026" })).Content);
            client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", login!.Token);

            DateTimeOffset backfilled = DateTimeOffset.UtcNow.AddHours(-2);
            var resp = await System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync(client, "/api/logs/ingest",
                Event("203.0.113.70", backfilled, "PROCESS.START", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"));
            var result = await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<Tum.Siem.Application.Contracts.Ingestion.IngestLogResponse>(resp.Content);

            var finding = Assert.Single(result!.BehavioralFindings);
            Assert.Equal(BehavioralFindingKinds.HighEntropyPayload, finding.Kind);
            Assert.Equal("base64", finding.Features["encoding"]);

            // ...and the alert is actually dispatched, stamped with the event's time.
            var alert = await captured.Alert.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal("BEHAVIORAL_HIGH_ENTROPY_PAYLOAD", alert.StandardAction);
            Assert.Equal("203.0.113.70", alert.ClientIp);
            Assert.InRange((alert.TimestampUtc - backfilled).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(1));
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }

            try { System.IO.Directory.Delete(dir, true); } catch { }
        }
    }

    private sealed class CapturingDispatcher : Tum.Trust.Security.Core.Interfaces.Logging.IAlertDispatcher
    {
        public System.Threading.Tasks.TaskCompletionSource<Tum.Trust.Security.Core.Models.Alerts.AlertNotification> Alert { get; } =
            new(System.Threading.Tasks.TaskCreationOptions.RunContinuationsAsynchronously);
        public void RegisterChannel(Tum.Trust.Security.Core.Models.Alerts.AlertChannelConfig channel) { }
        public System.Threading.Tasks.Task<int> DispatchAlertAsync(Tum.Trust.Security.Core.Models.Alerts.AlertNotification alert, System.Threading.CancellationToken cancellationToken = default)
        {
            if (alert.StandardAction.StartsWith("BEHAVIORAL_", StringComparison.Ordinal))
            {
                Alert.TrySetResult(alert);
            }

            return System.Threading.Tasks.Task.FromResult(1);
        }
        public void Dispose() { }
        public System.Threading.Tasks.ValueTask DisposeAsync() => System.Threading.Tasks.ValueTask.CompletedTask;
    }

    private static TumLogEntry Fail(string ip, DateTimeOffset at) => Event(ip, at, "AUTH.FAILED", "sshd: invalid password");

    [Fact]
    public void A_Late_Event_Does_Not_Form_A_Burst_With_Newer_Failures()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var events = Enumerable.Range(1, 4).Select(h => Fail("198.51.100.50", T0.AddHours(h)))
            .Append(Fail("198.51.100.50", T0))                                       // late arrival, hours before the others
            .Concat(Enumerable.Range(5, 20).Select(h => Fail("198.51.100.50", T0.AddMinutes(h * 50))));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>A clock after every test event, so the future-skew clamp never touches the scenarios.</summary>
    private static readonly TimeProvider Later = new FixedClock(new DateTimeOffset(2027, 6, 1, 0, 0, 0, TimeSpan.Zero));

    [Fact]
    public void A_Far_Future_Timestamp_Cannot_Expire_Current_Failure_History()
    {
        var analyzer = new BehavioralAnalyzer(new FixedClock(T0.AddDays(1)));
        var events = Enumerable.Range(0, 10).Select(i => Fail("198.51.100.54", T0.AddMinutes(i * 50)))
            .Append(Fail("198.51.100.54", T0.AddDays(30)))                            // forged: 30 days ahead
            .Concat(Enumerable.Range(10, 10).Select(i => Fail("198.51.100.54", T0.AddMinutes(i * 50))));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void The_Capacity_Cap_Does_Not_Rearm_A_Still_Running_Episode()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        // Every 50 minutes for ~5 days: 140 failures, past the 120-entry cap, all one episode.
        var events = Enumerable.Range(0, 140).Select(i => Fail("198.51.100.55", T0.AddMinutes(i * 50)));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void Burst_Suppression_Expires_With_The_Seven_Day_History()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var burst = Enumerable.Range(0, 6).Select(i => Fail("198.51.100.51", T0.AddSeconds(i * 20)));
        var dayEight = Enumerable.Range(0, 20).Select(h => Fail("198.51.100.51", T0.AddDays(8).AddHours(h)));

        Assert.Single(Feed(analyzer, burst.Concat(dayEight)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void Low_And_Slow_Rearms_For_A_New_Episode_But_Not_Within_One()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var first = Enumerable.Range(0, 30).Select(h => Fail("198.51.100.52", T0.AddHours(h)));             // 30 failures: one finding
        var second = Enumerable.Range(0, 20).Select(h => Fail("198.51.100.52", T0.AddDays(9).AddHours(h)));  // after 8 idle days

        Assert.Equal(2, Feed(analyzer, first.Concat(second)).Count(f => f.Kind == BehavioralFindingKinds.LowAndSlow));
    }

    [Fact]
    public void The_Finding_Reports_The_Peak_Five_Minute_Count()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var opening = Enumerable.Range(0, 4).Select(i => Fail("198.51.100.53", T0.AddMinutes(i)));
        var tail = Enumerable.Range(1, 16).Select(h => Fail("198.51.100.53", T0.AddHours(h)));

        var slow = Assert.Single(Feed(analyzer, opening.Concat(tail)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
        Assert.Equal("4", slow.Features["maxInBurstWindow"]);
    }

    [Theory]
    [InlineData(2000, false)]   // the bound is strict: exactly two seconds is not machine cadence
    [InlineData(1990, true)]
    public void Machine_Cadence_Requires_A_Mean_Gap_Under_Two_Seconds(int gapMs, bool expected)
    {
        var findings = Feed(new BehavioralAnalyzer(Later), Enumerable.Range(0, 12).Select(i => Event("203.0.113.60", T0.AddMilliseconds(i * gapMs))));
        Assert.Equal(expected, findings.Any(f => f.Kind == BehavioralFindingKinds.MachineCadence));
    }

    [Fact]
    public void Base64_Padding_Survives_Tokenization_After_A_Key_Separator()
    {
        string b64 = Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("Run1 the setup2 script now 3ok!"));        // 31 bytes: 42 data chars + "=="
        Assert.EndsWith("==", b64, StringComparison.Ordinal);

        var finding = Assert.Single(new BehavioralAnalyzer(Later).Observe(Event("203.0.113.61", T0, "HTTP.REQUEST", "POST /upload data=" + b64)));
        Assert.Equal("base64", finding.Features["encoding"]);
        Assert.Equal("44", finding.Features["tokenLength"]);
    }

    [Fact]
    public void A_Sha256_Digest_With_Mixed_Case_Is_Not_Base64()
        => Assert.Empty(new BehavioralAnalyzer(Later).Observe(Event("10.0.0.62", T0, "FIM.MODIFIED",
            "/etc/shadow sha256=9F86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")));
}
