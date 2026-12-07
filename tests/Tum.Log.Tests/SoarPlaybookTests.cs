// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>SOAR playbooks: alert triggers, approval-gated containment, ordered steps, SLA escalation, WORM audit.</summary>
public sealed class SoarPlaybookTests : IAsyncLifetime
{
    private sealed class Clock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Webhook : HttpMessageHandler
    {
        public List<string> Bodies { get; } = new();
        public List<Dictionary<string, string>> Headers { get; } = new();
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            Headers.Add(request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase));
            return new HttpResponseMessage(Status);
        }
    }

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class Recorder : IAlertDispatcher
    {
        public List<AlertNotification> Sent { get; } = new();
        public int Result { get; set; } = 1;
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Add(alert);
            return Task.FromResult(Result);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 4, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "soar_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    private static SoarPlaybookDto Containment => new()
    {
        Id = "sqli-block",
        Name = "Block SQLi source",
        Trigger = new SoarTriggerDto { RuleIds = ["web-sqli"], MinSeverity = "High" },
        Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp }, new SoarStepDto { Action = SoarActionKinds.RevokeSessions, Target = SoarTargets.User }],
        SlaMinutes = 15,
        WebhookUrl = "https://soar.example.test/hook"
    };

    private static AlertNotification SqliAlert(RiskSeverityBand band = RiskSeverityBand.High) => new()
    {
        Title = "SQLi from 203.0.113.9",
        SeverityBand = band,
        ClientIp = "203.0.113.9",
        StandardAction = "BLOCK",
        MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }],
        LogEntry = new TumLogEntry { UserId = "mallory", ApplicationName = "agent:web-01" }
    };

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_soar",
            ["Auth:SigningKey"] = "soar-playbook-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = "SoarAdmin!2026",
            ["Auth:AuditorPassword"] = "SoarAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(SoarController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
    }

    public async Task DisposeAsync()
    {
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    /// <summary>Wraps the real ledger; AppendEntryAsync throws while <see cref="FailAppends"/> is set.</summary>
    public class FlakyLedger : System.Reflection.DispatchProxy
    {
        public ITamperProofLogStorage Inner { get; set; } = null!;
        public bool FailAppends { get; set; }

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
        {
            if (FailAppends && targetMethod!.Name == nameof(ITamperProofLogStorage.AppendEntryAsync))
            {
                throw new IOException("ledger unavailable");
            }

            try
            {
                return targetMethod!.Invoke(Inner, args);
            }
            catch (System.Reflection.TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }

    private (SoarPlaybookService Soar, SoarTriggerDispatcher Dispatcher, Recorder Channels, Webhook Hook, Clock Clock) Build(string? dir = null, ITamperProofLogStorage? ledger = null, string? signingKey = null)
    {
        var hook = new Webhook();
        var clock = new Clock(T0);
        var soar = new SoarPlaybookService(ledger ?? _app!.Services.GetRequiredService<ITamperProofLogStorage>(), new Factory(hook),
            Options.Create(new SiemServerOptions { StorageDirectory = dir ?? Path.Combine(_dir, Guid.NewGuid().ToString("N")), SoarWebhookSigningKey = signingKey }), NullLogger<SoarPlaybookService>.Instance, clock);
        var channels = new Recorder();
        return (soar, new SoarTriggerDispatcher(channels, soar, NullLogger<SoarTriggerDispatcher>.Instance), channels, hook, clock);
    }

    [Fact]
    public async Task A_Matching_Alert_Waits_For_A_Justified_Approval_Then_Runs_Steps_In_Order()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");

        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = Assert.Single(soar.GetRuns());
        Assert.Equal(SoarRunStatuses.AwaitingApproval, run.Status);
        Assert.Empty(hook.Bodies);                                               // nothing runs before approval

        await Assert.ThrowsAsync<ArgumentException>(() => soar.ApproveAsync(run.Id, "analyst", "ok"));
        var done = await soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Completed, done.Status);
        Assert.Equal(2, hook.Bodies.Count);
        Assert.Contains("\"action\":\"block-ip\"", hook.Bodies[0], StringComparison.Ordinal);
        Assert.Contains("\"target\":\"203.0.113.9\"", hook.Bodies[0], StringComparison.Ordinal);
        Assert.Contains("\"target\":\"mallory\"", hook.Bodies[1], StringComparison.Ordinal);
        await Assert.ThrowsAsync<InvalidOperationException>(() => soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs"));

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(100);
        Assert.Contains(ledger, e => e.EventName == "SOAR.APPROVED" && e.UserId == "analyst" && e.PayloadSanitized.Contains(run.Id, StringComparison.Ordinal));
        Assert.Equal(2, ledger.Count(e => e.EventName == "SOAR.STEP" && e.PayloadSanitized.Contains(run.Id, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Lower_Severity_Other_Rules_And_Soar_Own_Alerts_Do_Not_Trigger()
    {
        var (soar, dispatcher, _, _, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");

        await dispatcher.DispatchAlertAsync(SqliAlert(RiskSeverityBand.Medium));
        var other = SqliAlert();
        other.MatchedRules = [new SigmaMatchResult { RuleId = "something-else" }];
        await dispatcher.DispatchAlertAsync(other);
        var own = SqliAlert();
        own.StandardAction = "SOAR_NOTIFY";
        await dispatcher.DispatchAlertAsync(own);

        Assert.Empty(soar.GetRuns());
    }

    [Fact]
    public async Task A_Failed_Step_Stops_The_Rest_And_The_Run_Fails()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        hook.Status = HttpStatusCode.BadGateway;
        await dispatcher.DispatchAlertAsync(SqliAlert());

        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Single(hook.Bodies);
        Assert.Single(run.Results);
    }

    [Fact]
    public async Task An_Unapproved_Run_Is_Escalated_Once_After_Its_Sla()
    {
        var (soar, dispatcher, channels, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());

        clock.Now = T0.AddMinutes(10);
        Assert.Equal(0, await soar.EscalateOverdueAsync());
        clock.Now = T0.AddMinutes(16);
        Assert.Equal(1, await soar.EscalateOverdueAsync());
        Assert.Equal(0, await soar.EscalateOverdueAsync());

        Assert.Single(channels.Sent, a => a.StandardAction.StartsWith("SOAR_SLA_ESCALATION", StringComparison.Ordinal) && a.SeverityBand == RiskSeverityBand.Critical);
        Assert.True(soar.GetRuns()[0].Escalated);
        Assert.Equal(SoarRunStatuses.AwaitingApproval, soar.GetRuns()[0].Status);   // still approvable
    }

    [Fact]
    public async Task A_Notify_Only_Playbook_Runs_Without_Approval()
    {
        var (soar, dispatcher, channels, hook, _) = Build();
        soar.UpsertPlaybook(new SoarPlaybookDto
        {
            Id = "page-oncall", Name = "Page on-call", RequiresApproval = false,
            Trigger = new SoarTriggerDto { StandardActions = ["IDENTITY_RBA"] },
            Steps = [new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.User }]
        }, "admin");
        var alert = SqliAlert();
        alert.StandardAction = "IDENTITY_RBA";

        await dispatcher.DispatchAlertAsync(alert);

        Assert.Equal(SoarRunStatuses.Completed, Assert.Single(soar.GetRuns()).Status);
        Assert.Contains(channels.Sent, a => a.StandardAction == "SOAR_NOTIFY");
        Assert.Empty(hook.Bodies);
    }

    [Theory]
    [InlineData(null, true, "https webhook")]                                    // containment without a webhook
    [InlineData("http://soar.example.test/hook", true, "https webhook")]         // cleartext to a remote host
    [InlineData("https://soar.example.test/hook", false, "must require analyst approval")]
    public void Unsafe_Playbooks_Are_Rejected(string? webhook, bool requiresApproval, string message)
    {
        var (soar, _, _, _, _) = Build();
        var ex = Assert.Throws<ArgumentException>(() => soar.UpsertPlaybook(Containment with { WebhookUrl = webhook, RequiresApproval = requiresApproval }, "admin"));
        Assert.Contains(message, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Playbooks_Persist_Across_Restarts()
    {
        string dir = Path.Combine(_dir, "persist");
        Build(dir).Soar.UpsertPlaybook(Containment, "admin");
        Assert.Equal("sqli-block", Assert.Single(Build(dir).Soar.GetPlaybooks()).Id);
    }

    [Fact]
    public async Task Only_Incident_Writers_Approve_And_Only_Alert_Managers_Define_Playbooks()
    {
        using var auditor = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var login = await (await auditor.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "auditor", Password = "SoarAudit!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        auditor.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PutAsJsonAsync("/api/soar/playbooks/x1", Containment)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PostAsJsonAsync("/api/soar/runs/abc/approve", new { justification = "auditor tries to run containment" })).StatusCode);

        using var admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var adminLogin = await (await admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "SoarAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin!.Token);
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/api/soar/playbooks/sqli-block", Containment)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync("/api/soar/playbooks/bad", Containment with { WebhookUrl = null })).StatusCode);
    }

    [Fact]
    public void A_Failed_Save_Leaves_The_Live_Configuration_Unchanged()
    {
        string dir = Path.Combine(_dir, "readonly");
        var (soar, _, _, _, _) = Build(dir);
        Directory.CreateDirectory(Path.Combine(dir, "soar_playbooks.json.tmp"));   // the temp file can't be written

        Assert.ThrowsAny<Exception>(() => soar.UpsertPlaybook(Containment, "admin"));   // IOException or UnauthorizedAccessException by platform
        Assert.Empty(soar.GetPlaybooks());
    }

    [Theory]
    [InlineData("agent:web-01", "web-01")]
    [InlineData("sshd", null)]
    [InlineData("nginx", null)]
    [InlineData("agent:", null)]
    public void Only_Agent_Sourced_Alerts_Name_A_Host(string applicationName, string? host)
        => Assert.Equal(host, SoarPlaybookService.HostOf(new TumLogEntry { ApplicationName = applicationName }));

    [Fact]
    public async Task Approval_Executes_The_Definition_The_Alert_Triggered_Not_A_Later_Edit()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = soar.GetRuns()[0];

        soar.UpsertPlaybook(Containment with { Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host }] }, "admin");
        var done = await soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(2, hook.Bodies.Count);                                      // block-ip + revoke-sessions, as triggered
        Assert.DoesNotContain(hook.Bodies, b => b.Contains("isolate-host", StringComparison.Ordinal));
        Assert.Equal(64, done.DefinitionSha256.Length);
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(100);
        Assert.Contains(ledger, e => e.EventName == "SOAR.APPROVED" && e.PayloadSanitized.Contains(done.DefinitionSha256, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Refused_Decision_Record_Puts_The_Run_Back_To_Awaiting_Approval()
    {
        var ledger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, FlakyLedger>();
        var control = (FlakyLedger)(object)ledger;
        control.Inner = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var (soar, dispatcher, _, hook, _) = Build(ledger: ledger);
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        string id = soar.GetRuns()[0].Id;

        control.FailAppends = true;
        await Assert.ThrowsAsync<IOException>(() => soar.ApproveAsync(id, "analyst", "Confirmed SQLi in WAF logs"));
        Assert.Equal(SoarRunStatuses.AwaitingApproval, soar.GetRuns()[0].Status);
        Assert.Empty(hook.Bodies);

        control.FailAppends = false;
        Assert.Equal(SoarRunStatuses.Completed, (await soar.ApproveAsync(id, "analyst", "Confirmed SQLi in WAF logs")).Status);
    }

    [Fact]
    public async Task An_Undelivered_Escalation_Stays_Eligible()
    {
        var (soar, dispatcher, channels, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        clock.Now = T0.AddMinutes(16);

        channels.Result = 0;                                                     // no channel took it
        Assert.Equal(0, await soar.EscalateOverdueAsync());
        Assert.False(soar.GetRuns()[0].Escalated);

        channels.Result = 1;
        Assert.Equal(1, await soar.EscalateOverdueAsync());
        Assert.True(soar.GetRuns()[0].Escalated);
    }

    [Fact]
    public async Task Live_Runs_Are_Bounded_And_Never_Evicted()
    {
        var (soar, dispatcher, _, _, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        for (int i = 0; i < SoarPlaybookService.MaxRuns + 5; i++)
        {
            await dispatcher.DispatchAlertAsync(SqliAlert());
        }

        var runs = soar.GetRuns();
        Assert.Equal(SoarPlaybookService.MaxRuns, runs.Count);                   // admission stops at the bound
        Assert.All(runs, r => Assert.Equal(SoarRunStatuses.AwaitingApproval, r.Status));
    }

    [Fact]
    public void An_Isolate_Host_Step_Must_Target_The_Host()
    {
        var (soar, _, _, _, _) = Build();
        var ex = Assert.Throws<ArgumentException>(() => soar.UpsertPlaybook(Containment with
        {
            Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.ClientIp }]
        }, "admin"));
        Assert.Contains("must target the host", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Isolation_Fails_Without_An_Agent_Host_Instead_Of_Using_The_Client_Ip()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment with { Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host }] }, "admin");
        var alert = SqliAlert();
        alert.LogEntry = new TumLogEntry { UserId = "mallory", ApplicationName = "nginx" };   // not agent-sourced
        await dispatcher.DispatchAlertAsync(alert);

        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Empty(hook.Bodies);
        Assert.Contains("no host", run.Results[0].Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Escalated_Run_Stays_Marked_Escalated_After_It_Completes()
    {
        var (soar, dispatcher, _, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        clock.Now = T0.AddMinutes(16);
        Assert.Equal(1, await soar.EscalateOverdueAsync());

        var done = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Completed, done.Status);
        Assert.True(done.Escalated);
        Assert.True(soar.GetRuns()[0].Escalated);
    }

    private const string Key = "soar-webhook-signing-key-0123456789abcdef";

    private async Task<(SoarPlaybookService Soar, SoarRunDto Run, Webhook Hook, Clock Clock)> ApprovedRunAsync(string? signingKey = Key)
    {
        var (soar, dispatcher, _, hook, clock) = Build(signingKey: signingKey);
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");
        return (soar, run, hook, clock);
    }

    private static (string Timestamp, string Signature, string Body) Report(Clock clock, string deliveryId, string status, string key = Key, int skewSeconds = 0)
    {
        long ts = clock.Now.AddSeconds(skewSeconds).ToUnixTimeSeconds();
        string body = $"{{\"deliveryId\":\"{deliveryId}\",\"status\":\"{status}\",\"detail\":\"EDR ticket 42\"}}";
        return (ts.ToString(System.Globalization.CultureInfo.InvariantCulture), SoarPlaybookService.Sign(key, ts, body), body);
    }

    [Fact]
    public async Task Signed_Webhooks_Carry_A_Verifiable_Signature_And_A_Stable_Idempotency_Key()
    {
        var (_, run, hook, clock) = await ApprovedRunAsync();

        Assert.Equal(2, hook.Bodies.Count);
        for (int i = 0; i < 2; i++)
        {
            var headers = hook.Headers[i];
            Assert.Equal($"{run.Id}.{i}", headers["Idempotency-Key"]);
            Assert.Equal($"{run.Id}.{i}", headers[SoarHeaders.Delivery]);
            Assert.Equal(clock.Now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), headers[SoarHeaders.Timestamp]);
            // The receiver recomputes the HMAC over exactly the bytes it received.
            Assert.Equal(SoarPlaybookService.Sign(Key, clock.Now.ToUnixTimeSeconds(), hook.Bodies[i]), headers[SoarHeaders.Signature]);
            Assert.Contains($"\"deliveryId\":\"{run.Id}.{i}\"", hook.Bodies[i], StringComparison.Ordinal);
            Assert.Contains($"\"callbackPath\":\"/api/soar/runs/{run.Id}/callback\"", hook.Bodies[i], StringComparison.Ordinal);
        }

        Assert.Equal([$"{run.Id}.0", $"{run.Id}.1"], run.Results.Select(r => r.DeliveryId!).ToArray());
    }

    [Fact]
    public void The_Signature_Wire_Format_Matches_The_Documented_Node_And_Python_Recipe()
        // Same vector as docs/features/INCIDENT_MANAGEMENT.md: HMAC-SHA256(key, "{timestamp}.{body}"), lowercase hex.
        => Assert.Equal("sha256=87ec9fabc48ba6199a9dba81b4c29e0524825710ba232817eeab02cd5cbff85c",
            SoarPlaybookService.Sign(Key, 1796220000, "{\"deliveryId\":\"r1.0\",\"status\":\"succeeded\"}"));

    [Fact]
    public async Task Without_A_Key_Webhooks_Are_Unsigned_And_Callbacks_Are_Refused()
    {
        var (soar, run, hook, clock) = await ApprovedRunAsync(signingKey: null);
        Assert.False(hook.Headers[0].ContainsKey(SoarHeaders.Signature));
        Assert.Equal($"{run.Id}.0", hook.Headers[0]["Idempotency-Key"]);   // still idempotent

        var (ts, sig, body) = Report(clock, $"{run.Id}.0", "succeeded");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => soar.RecordCallbackAsync(run.Id, ts, sig, body));
        Assert.Throws<ArgumentException>(() => Build(signingKey: "too-short"));
    }

    [Fact]
    public async Task A_Signed_Callback_Is_Recorded_In_Worm_Once_And_A_Reported_Failure_Fails_The_Run()
    {
        var (soar, run, _, clock) = await ApprovedRunAsync();
        Assert.Equal(SoarRunStatuses.Completed, run.Status);

        var ok = Report(clock, $"{run.Id}.0", "succeeded");
        var after = await soar.RecordCallbackAsync(run.Id, ok.Timestamp, ok.Signature, ok.Body);
        Assert.Equal("succeeded", after.Results[0].CallbackStatus);
        Assert.Equal("EDR ticket 42", after.Results[0].CallbackDetail);
        Assert.Equal(SoarRunStatuses.Completed, after.Status);

        await soar.RecordCallbackAsync(run.Id, ok.Timestamp, ok.Signature, ok.Body);   // redelivered: no second record
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(200);
        Assert.Single(ledger, e => e.EventName == "SOAR.CALLBACK" && e.PayloadSanitized.Contains($"delivery={run.Id}.0", StringComparison.Ordinal));

        var contradiction = Report(clock, $"{run.Id}.0", "failed");
        await Assert.ThrowsAsync<InvalidOperationException>(() => soar.RecordCallbackAsync(run.Id, contradiction.Timestamp, contradiction.Signature, contradiction.Body));

        // The automation later reports that the second action failed: the run is no longer a success.
        var failed = Report(clock, $"{run.Id}.1", "failed");
        var final = await soar.RecordCallbackAsync(run.Id, failed.Timestamp, failed.Signature, failed.Body);
        Assert.False(final.Results[1].Succeeded);
        Assert.Equal(SoarRunStatuses.Failed, final.Status);
    }

    [Fact]
    public async Task Forged_Stale_Malformed_Or_Unknown_Callbacks_Are_Rejected_Without_A_Record()
    {
        var (soar, run, _, clock) = await ApprovedRunAsync();
        var good = Report(clock, $"{run.Id}.0", "succeeded");

        var forged = Report(clock, $"{run.Id}.0", "succeeded", key: "another-key-that-is-long-enough-0123456789");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => soar.RecordCallbackAsync(run.Id, forged.Timestamp, forged.Signature, forged.Body));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => soar.RecordCallbackAsync(run.Id, good.Timestamp, good.Signature, good.Body.Replace("succeeded", "failed")));   // body changed after signing
        var stale = Report(clock, $"{run.Id}.0", "succeeded", skewSeconds: -(SoarPlaybookService.CallbackMaxAgeSeconds + 1));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => soar.RecordCallbackAsync(run.Id, stale.Timestamp, stale.Signature, stale.Body));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => soar.RecordCallbackAsync(run.Id, null, good.Signature, good.Body));

        var unknown = Report(clock, $"{run.Id}.9", "succeeded");
        await Assert.ThrowsAsync<KeyNotFoundException>(() => soar.RecordCallbackAsync(run.Id, unknown.Timestamp, unknown.Signature, unknown.Body));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => soar.RecordCallbackAsync("no-such-run", good.Timestamp, good.Signature, good.Body));
        var badStatus = Report(clock, $"{run.Id}.0", "maybe");
        await Assert.ThrowsAsync<ArgumentException>(() => soar.RecordCallbackAsync(run.Id, badStatus.Timestamp, badStatus.Signature, badStatus.Body));

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(200);
        Assert.DoesNotContain(ledger, e => e.EventName == "SOAR.CALLBACK" && e.PayloadSanitized.Contains(run.Id, StringComparison.Ordinal));
        Assert.Null(soar.GetRuns().Single(r => r.Id == run.Id).Results[0].CallbackStatus);
    }

    [Fact]
    public async Task The_Callback_Endpoint_Takes_No_User_Token_But_Refuses_An_Unsigned_Request()
    {
        using var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var response = await client.PostAsync("/api/soar/runs/run-1/callback",
            new StringContent("{\"deliveryId\":\"run-1.0\",\"status\":\"succeeded\"}", System.Text.Encoding.UTF8, "application/json"));

        // 401 from the signature check (this host has no signing key), not from the bearer-token policy.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("SoarWebhookSigningKey", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Containment_On_Ot_Protected_Target_Is_Refused_And_Metadata_Webhook_Is_Blocked()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        Assert.Throws<ArgumentException>(() => soar.UpsertPlaybook(Containment with { WebhookUrl = "https://169.254.169.254/soar" }, "admin"));

        var otLock = new Tum.Siem.Infrastructure.Detection.OtActuationLock(["192.168.50.0/24"]);
        var ledger = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var otSoar = new SoarPlaybookService(ledger, new Factory(hook), Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "ot_soar") }),
            NullLogger<SoarPlaybookService>.Instance, new Clock(T0), otLock);
        var otDispatcher = new SoarTriggerDispatcher(new Recorder(), otSoar, NullLogger<SoarTriggerDispatcher>.Instance);

        otSoar.UpsertPlaybook(Containment, "admin");
        var alert = SqliAlert();
        alert.ClientIp = "192.168.50.10";
        await otDispatcher.DispatchAlertAsync(alert);

        var run = await otSoar.ApproveAsync(otSoar.GetRuns()[0].Id, "analyst", "Approved containment for test");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Empty(hook.Bodies);
        Assert.Contains("OT/ICS", run.Results[0].Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ot_Sample_Telemetry_Is_Tenant_Scoped_And_Safety_Read_Failure_Transitions_Run_To_Failed()
    {
        var otLock = new Tum.Siem.Infrastructure.Detection.OtActuationLock();
        otLock.RecordRecentTelemetry("tenant-a", new TumLogEntry
        {
            EventName = "OT.TELEMETRY.SAMPLE",
            Attributes = new Dictionary<string, string> { ["device_id"] = "plc-line-1", [TumLogAttributes.DestinationIp] = "10.60.0.5" }
        });
        Assert.True(otLock.Protects("10.60.0.5", null, "tenant-a"));
        Assert.False(otLock.Protects("10.60.0.5", null, "tenant-b"));

        var hook = new Webhook();
        var failingLedger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, FailingReadLedger>();
        ((FailingReadLedger)(object)failingLedger).Inner = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var soar = new SoarPlaybookService(failingLedger, new Factory(hook),
            Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "fail_read_soar") }),
            NullLogger<SoarPlaybookService>.Instance, new Clock(T0), otLock);
        var dispatcher = new SoarTriggerDispatcher(new Recorder(), soar, NullLogger<SoarTriggerDispatcher>.Instance);

        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Approved containment for test");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Equal(SoarRunStatuses.Failed, soar.GetRuns()[0].Status);
        Assert.Empty(hook.Bodies);
        Assert.Contains("failed closed", run.Results[0].Detail, StringComparison.OrdinalIgnoreCase);
    }

    public class FailingReadLedger : System.Reflection.DispatchProxy
    {
        public ITamperProofLogStorage Inner { get; set; } = null!;
        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ITamperProofLogStorage.GetRecentEntriesAsync))
            {
                return Task.FromException<IReadOnlyList<TumLogEntry>>(new IOException("ledger read failed"));
            }

            try
            {
                return targetMethod.Invoke(Inner, args);
            }
            catch (System.Reflection.TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }
}
