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
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>AI containment recommendations need an authorized, justified human approval and are WORM-audited.</summary>
public sealed class ContainmentApprovalTests : IAsyncLifetime
{
    private const string ModelOutput = """
        {"summary":"SQLi from one source","severityAssessment":"High","confidence":"High",
         "containment":[
           {"action":"block-indicator","target":"203.0.113.66","reason":"source of the UNION SELECT probes"},
           {"action":"revoke-session","target":"svc-report","reason":"account used by the attacker"},
           {"action":"rm -rf /","target":"everything","reason":"not an allowed action"},
           {"action":"isolate-host","target":"","reason":"empty target"}
         ]}
        """;

    private sealed class StubAnalyzer : IAiThreatAnalyzerService
    {
        public AiThreatAnalysisResponse Response { get; set; } = new();
        public Task<AiThreatAnalysisResponse> AnalyzeAsync(AnalyzeAttackRequest request, string? actor = null, CancellationToken cancellationToken = default)
            => Task.FromResult(Response);
        public AiProviderConfigResponse GetConfig() => throw new NotSupportedException();
        public Task<AiProviderConfigResponse> UpdateConfigAsync(UpdateAiProviderConfigRequest request, string? actor = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<AiConnectionTestResponse> TestConnectionAsync(UpdateAiProviderConfigRequest? overrideRequest = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class RecordingExecutor : IContainmentExecutor
    {
        public List<ContainmentProposalDto> Executed { get; } = new();
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Executed.Add(proposal);
            return Task.FromResult(new ContainmentExecutionResult(true, $"playbook ran for {proposal.Action}"));
        }
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "containment_" + Guid.NewGuid().ToString("N"));
    private readonly StubAnalyzer _analyzer = new();
    private readonly RecordingExecutor _executor = new();
    private WebApplication? _app;

    internal static AiThreatAnalysisResponse Parse(string raw)
        => (AiThreatAnalysisResponse)typeof(AiThreatAnalyzerService)
            .GetMethod("ParseModelAnalysisOutput", BindingFlags.NonPublic | BindingFlags.Static, [typeof(string), typeof(string), typeof(string), typeof(bool), typeof(int), typeof(long), typeof(bool)])!
            .Invoke(null, [raw, "ollama", "m", true, 1, 1L, true])!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_containment",
            ["Auth:SigningKey"] = "containment-test-signing-key-32-bytes-minimum!!!",
            ["Auth:AdminPassword"] = "ContainAdmin!2026",
            ["Auth:AuditorPassword"] = "ContainAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<IAiThreatAnalyzerService>(_analyzer);
        builder.Services.AddSingleton<IContainmentExecutor>(_executor);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(ContainmentController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _analyzer.Response = Parse(ModelOutput) with { PromptSha256 = new string('a', 64) };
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

    private async Task<HttpClient> Login(string user, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        return client;
    }

    [Fact]
    public void Only_Allowlisted_Actions_With_A_Target_Survive_Parsing()
    {
        var proposals = Parse(ModelOutput).ContainmentProposals;

        Assert.Equal(new[] { ContainmentActionKinds.BlockIndicator, ContainmentActionKinds.RevokeSession }, proposals.Select(p => p.Action));
        Assert.Equal("203.0.113.66", proposals[0].Target);
    }

    [Fact]
    public void The_Containment_Property_Is_Read_Whatever_Its_Casing()
        => Assert.Equal(2, Parse(ModelOutput.Replace("\"containment\"", "\"Containment\"", StringComparison.Ordinal)).ContainmentProposals.Count);

    [Fact]
    public async Task Ai_Output_Only_Creates_Pending_Proposals_And_Execution_Waits_For_A_Justified_Approval()
    {
        using var admin = await Login("admin", "ContainAdmin!2026");
        var analysis = await (await admin.PostAsJsonAsync("/api/ai/analyze", new { logId = (string?)null }))
            .Content.ReadFromJsonAsync<AiThreatAnalysisResponse>();

        Assert.Equal(2, analysis!.ContainmentProposals.Count);
        Assert.All(analysis.ContainmentProposals, p =>
        {
            Assert.Equal(ContainmentStatuses.Pending, p.Status);
            Assert.Equal(64, p.RecommendationDigest.Length);
            Assert.False(string.IsNullOrEmpty(p.BlastRadius));
        });
        Assert.Empty(_executor.Executed);                                        // the model's output alone ran nothing

        string id = analysis.ContainmentProposals[0].Id;
        var noJustification = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "ok" });
        Assert.Equal(HttpStatusCode.BadRequest, noJustification.StatusCode);
        Assert.Empty(_executor.Executed);

        var approved = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "Confirmed SQLi source in WAF and app logs" });
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);
        var decided = await approved.Content.ReadFromJsonAsync<ContainmentProposalDto>();
        Assert.Equal(ContainmentStatuses.Executed, decided!.Status);
        Assert.Equal("admin", decided.DecidedBy);
        Assert.Single(_executor.Executed);

        var again = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "Confirmed SQLi source in WAF and app logs" });
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Single(_executor.Executed);

        string other = analysis.ContainmentProposals[1].Id;
        var rejected = await (await admin.PostAsJsonAsync($"/api/containment/proposals/{other}/reject", new { justification = "Service account is shared; rotate instead" }))
            .Content.ReadFromJsonAsync<ContainmentProposalDto>();
        Assert.Equal(ContainmentStatuses.Rejected, rejected!.Status);
        Assert.Single(_executor.Executed);

        // Both decisions are in the WORM ledger with operator, digest and justification.
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(50);
        var approvedEntry = Assert.Single(ledger, e => e.EventName == "CONTAINMENT.APPROVED");
        Assert.Equal("admin", approvedEntry.UserId);
        Assert.Contains(decided.RecommendationDigest, approvedEntry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("Confirmed SQLi source", approvedEntry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Single(ledger, e => e.EventName == "CONTAINMENT.REJECTED" && e.PayloadSanitized.Contains("rotate instead", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Role_Without_Incident_Write_Cannot_Approve()
    {
        using var admin = await Login("admin", "ContainAdmin!2026");
        var analysis = await (await admin.PostAsJsonAsync("/api/ai/analyze", new { logId = (string?)null }))
            .Content.ReadFromJsonAsync<AiThreatAnalysisResponse>();

        using var auditor = await Login("auditor", "ContainAudit!2026");
        var attempt = await auditor.PostAsJsonAsync($"/api/containment/proposals/{analysis!.ContainmentProposals[0].Id}/approve",
            new { justification = "Auditor trying to execute containment" });

        Assert.Equal(HttpStatusCode.Forbidden, attempt.StatusCode);
        Assert.Empty(_executor.Executed);
    }

    [Fact]
    public async Task Without_An_Executor_An_Approval_Is_Recorded_But_Not_Executed()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var service = new ContainmentApprovalService(storage);
        var registered = await service.RegisterAsync(Parse(ModelOutput), "analyst");

        var decided = await service.ApproveAsync(registered.ContainmentProposals[0].Id, "analyst", "Approved during incident bridge call");

        Assert.Equal(ContainmentStatuses.ApprovedAwaitingExecutor, decided.Status);
        Assert.Contains("not executed", decided.Outcome, StringComparison.Ordinal);
    }

    /// <summary>Wraps the real ledger; AppendEntryAsync throws while <see cref="FailAppends"/> is set.</summary>
    public class FlakyLedger : DispatchProxy
    {
        public ITamperProofLogStorage Inner { get; set; } = null!;
        public bool FailAppends { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (FailAppends && targetMethod!.Name == nameof(ITamperProofLogStorage.AppendEntryAsync))
            {
                throw new IOException("ledger unavailable");
            }

            try
            {
                return targetMethod!.Invoke(Inner, args);
            }
            catch (TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }

    private sealed class CancelingExecutor : IContainmentExecutor
    {
        public int Calls { get; private set; }
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Calls++;
            throw new OperationCanceledException();
        }
    }

    private (ITamperProofLogStorage Ledger, FlakyLedger Control) Flaky()
    {
        var ledger = DispatchProxy.Create<ITamperProofLogStorage, FlakyLedger>();
        var control = (FlakyLedger)(object)ledger;
        control.Inner = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        return (ledger, control);
    }

    [Fact]
    public async Task The_Digest_Separates_Fields_Unambiguously()
    {
        var service = new ContainmentApprovalService(_app!.Services.GetRequiredService<ITamperProofLogStorage>());
        var analysis = new AiThreatAnalysisResponse
        {
            PromptSha256 = "p",
            ContainmentProposals =
            [
                new ContainmentProposalDto { Action = ContainmentActionKinds.RevokeSession, Target = "ops|svc", Reason = "review" },
                new ContainmentProposalDto { Action = ContainmentActionKinds.RevokeSession, Target = "ops", Reason = "svc|review" },
            ]
        };
        var registered = (await service.RegisterAsync(analysis, "analyst")).ContainmentProposals;
        Assert.NotEqual(registered[0].RecommendationDigest, registered[1].RecommendationDigest);
    }

    [Fact]
    public async Task A_Refused_Decision_Record_Releases_The_Claim_And_Executes_Nothing()
    {
        var (ledger, control) = Flaky();
        var executor = new RecordingExecutor();
        var service = new ContainmentApprovalService(ledger, executor);
        string id = (await service.RegisterAsync(Parse(ModelOutput), "analyst")).ContainmentProposals[0].Id;

        control.FailAppends = true;
        await Assert.ThrowsAsync<IOException>(() => service.ApproveAsync(id, "analyst", "Confirmed in the WAF logs"));
        Assert.Empty(executor.Executed);
        Assert.Equal(ContainmentStatuses.Pending, service.List().Single(p => p.Id == id).Status);   // retryable

        control.FailAppends = false;
        var decided = await service.ApproveAsync(id, "analyst", "Confirmed in the WAF logs");
        Assert.Equal(ContainmentStatuses.Executed, decided.Status);
        Assert.Single(executor.Executed);
    }

    [Fact]
    public async Task A_Refused_Outcome_Record_Is_Kept_And_Written_Later_Without_Re_Executing()
    {
        var (ledger, control) = Flaky();

        // The decision record is written, then the ledger goes away for the outcome record only.
        var flakyExecutor = new FlakyAfterExecute(control);
        var service2 = new ContainmentApprovalService(ledger, flakyExecutor);
        var p2 = (await service2.RegisterAsync(Parse(ModelOutput), "analyst")).ContainmentProposals;
        var decided = await service2.ApproveAsync(p2[0].Id, "analyst", "Confirmed in the WAF logs");
        Assert.Equal(ContainmentStatuses.Executed, decided.Status);
        Assert.Equal(1, service2.PendingAuditRecords);                          // outcome kept, not lost

        control.FailAppends = false;
        await service2.RejectAsync(p2[1].Id, "analyst", "Shared account; rotate instead");   // next decision flushes it
        Assert.Equal(0, service2.PendingAuditRecords);
        Assert.Equal(1, flakyExecutor.Calls);                                   // the action never ran twice
    }

    private sealed class FlakyAfterExecute(FlakyLedger control) : IContainmentExecutor
    {
        public int Calls { get; private set; }
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Calls++;
            control.FailAppends = true;                                         // the ledger goes away after the action ran
            return Task.FromResult(new ContainmentExecutionResult(true, "ran"));
        }
    }

    [Fact]
    public async Task An_Interrupted_Execution_Is_Recorded_For_Reconciliation_Not_Retried()
    {
        var executor = new CancelingExecutor();
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var service = new ContainmentApprovalService(storage, executor);
        string id = (await service.RegisterAsync(Parse(ModelOutput), "analyst")).ContainmentProposals[0].Id;

        var decided = await service.ApproveAsync(id, "analyst", "Confirmed in the WAF logs");

        Assert.Equal(ContainmentStatuses.ExecutionInterrupted, decided.Status);
        Assert.Contains("reconcile", decided.Outcome, StringComparison.Ordinal);
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(id, "analyst", "Confirmed in the WAF logs"));
        Assert.Equal(1, executor.Calls);
        var ledger = await storage.GetRecentEntriesAsync(50);
        Assert.Contains(ledger, e => e.EventName == "CONTAINMENT.OUTCOME" && e.PayloadSanitized.Contains(ContainmentStatuses.ExecutionInterrupted, StringComparison.Ordinal));
    }
}
