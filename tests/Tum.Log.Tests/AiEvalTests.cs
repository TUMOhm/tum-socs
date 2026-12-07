// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>The BYOM AI eval scores labeled cases and its drift gate catches a regressed provider/model.</summary>
public sealed class AiEvalTests : IAsyncLifetime
{
    /// <summary>Replays answers: right for every case, or degraded for the listed case ids.</summary>
    private sealed class ReplayAnalyzer(string model, ISet<string>? degraded = null, bool fail = false) : IAiThreatAnalyzerService
    {
        public Task<AiThreatAnalysisResponse> AnalyzeAsync(AnalyzeAttackRequest request, string? actor = null, CancellationToken cancellationToken = default)
        {
            if (fail)
            {
                throw new AiProviderUpstreamException(502, "provider down");
            }

            var c = AiEvalService.DefaultCases.Single(x => x.Event.PayloadSanitized == request.Event!.PayloadSanitized);
            bool bad = degraded?.Contains(c.Id) == true;
            return Task.FromResult(new AiThreatAnalysisResponse
            {
                Provider = "ollama",
                Model = model,
                AttackClassification = "Attack",
                SeverityAssessment = bad ? "Low" : c.ExpectedMinSeverity,
                MitreTechniques = bad ? [] : c.ExpectedTechniques.Select(t => $"{t} - technique").ToList(),
                IndicatorsOfCompromise = c.ExpectedIocs.ToList()
            });
        }

        public AiProviderConfigResponse GetConfig() => throw new NotSupportedException();
        public Task<AiProviderConfigResponse> UpdateConfigAsync(UpdateAiProviderConfigRequest request, string? actor = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<AiConnectionTestResponse> TestConnectionAsync(UpdateAiProviderConfigRequest? overrideRequest = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>Answers correctly, but its model changes halfway through the run (a config change mid-run).</summary>
    private sealed class SwitchingAnalyzer : IAiThreatAnalyzerService
    {
        private int _calls;
        public Task<AiThreatAnalysisResponse> AnalyzeAsync(AnalyzeAttackRequest request, string? actor = null, CancellationToken cancellationToken = default)
        {
            var c = AiEvalService.DefaultCases.Single(x => x.Event.PayloadSanitized == request.Event!.PayloadSanitized);
            return Task.FromResult(new AiThreatAnalysisResponse
            {
                Provider = "ollama",
                Model = _calls++ < 4 ? "model-a" : "model-b",
                AttackClassification = "Attack",
                SeverityAssessment = c.ExpectedMinSeverity,
                MitreTechniques = c.ExpectedTechniques.ToList()
            });
        }

        public AiProviderConfigResponse GetConfig() => throw new NotSupportedException();
        public Task<AiProviderConfigResponse> UpdateConfigAsync(UpdateAiProviderConfigRequest request, string? actor = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<AiConnectionTestResponse> TestConnectionAsync(UpdateAiProviderConfigRequest? overrideRequest = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>Always answers with unstructured prose.</summary>
    private sealed class ProseAnalyzer : IAiThreatAnalyzerService
    {
        public Task<AiThreatAnalysisResponse> AnalyzeAsync(AnalyzeAttackRequest request, string? actor = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new AiThreatAnalysisResponse { Provider = "ollama", Model = "prose", AttackClassification = "Unstructured Response" });

        public AiProviderConfigResponse GetConfig() => throw new NotSupportedException();
        public Task<AiProviderConfigResponse> UpdateConfigAsync(UpdateAiProviderConfigRequest request, string? actor = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<AiConnectionTestResponse> TestConnectionAsync(UpdateAiProviderConfigRequest? overrideRequest = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ai_eval_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ai_eval",
            ["Auth:SigningKey"] = "ai-eval-test-signing-key-32-bytes-minimum!!!!!!",
            ["Auth:AdminPassword"] = "AiEvalAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        _app = builder.Build();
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

    private AiEvalService Service(IAiThreatAnalyzerService ai)
        => new(ai, _app!.Services.GetRequiredService<ITamperProofLogStorage>(), Options.Create(new SiemServerOptions { StorageDirectory = _dir }));

    [Fact]
    public async Task A_Regressed_Model_Fails_The_Drift_Gate_Against_The_Promoted_Baseline()
    {
        var good = await Service(new ReplayAnalyzer("llama-x")).RunAsync("admin");
        Assert.Equal(100, good.AccuracyPercent);
        Assert.True(good.GatePassed);                                            // no baseline yet: meets the floor
        Assert.Null(good.BaselineAccuracyPercent);

        var service = Service(new ReplayAnalyzer("llama-x"));
        await service.RunAsync("admin");
        service.PromoteLastAsBaseline("admin");

        // Same provider+model, now wrong on two of eight cases: 75%, 25 points under the baseline.
        var regressed = await Service(new ReplayAnalyzer("llama-x", new HashSet<string> { "sqli-union", "lsass-dump" })).RunAsync("admin");
        Assert.Equal(75, regressed.AccuracyPercent);
        Assert.Equal(100, regressed.BaselineAccuracyPercent);
        Assert.Equal(-25, regressed.DriftPoints);
        Assert.False(regressed.GatePassed);
        Assert.False(regressed.Cases.Single(c => c.Id == "sqli-union").Passed);

        // Baselines are per provider+model: another model starts from the floor.
        Assert.Null((await Service(new ReplayAnalyzer("llama-y")).RunAsync("admin")).BaselineAccuracyPercent);

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(50);
        Assert.Contains(ledger, e => e.EventName == "AI.EVAL_RUN" && e.PayloadSanitized.Contains("gate=fail", StringComparison.Ordinal));
        Assert.Contains(ledger, e => e.EventName == "AI.EVAL_BASELINE");
    }

    [Fact]
    public async Task Provider_Errors_Score_As_Failures_And_Cannot_Become_A_Baseline()
    {
        var service = Service(new ReplayAnalyzer("m", fail: true));
        var report = await service.RunAsync("admin");

        Assert.Equal(0, report.AccuracyPercent);
        Assert.False(report.GatePassed);
        Assert.All(report.Cases, c => Assert.NotNull(c.Error));
        Assert.Throws<InvalidOperationException>(() => service.PromoteLastAsBaseline("admin"));
    }

    [Fact]
    public void Scoring_Requires_Structure_Severity_And_Half_The_Techniques()
    {
        var c = AiEvalService.DefaultCases.Single(x => x.Id == "ransomware-ext");
        AiEvalCaseResultDto Score(AiThreatAnalysisResponse a) => AiEvalService.Score(c, a);

        Assert.True(Score(new() { AttackClassification = "Ransomware", SeverityAssessment = "Critical", MitreTechniques = ["T1486 - Data Encrypted for Impact"] }).Passed);
        Assert.False(Score(new() { AttackClassification = "Unstructured Response", SeverityAssessment = "Critical", MitreTechniques = ["T1486"] }).Passed);
        Assert.False(Score(new() { AttackClassification = "Ransomware", SeverityAssessment = "High", MitreTechniques = ["T1486"] }).Passed);   // below Critical
        Assert.False(Score(new() { AttackClassification = "Ransomware", SeverityAssessment = "Critical", MitreTechniques = ["T1059"] }).Passed);
    }

    [Fact]
    public async Task A_Run_Whose_Model_Changed_Midway_Is_Mixed_And_Cannot_Be_Promoted()
    {
        var service = Service(new SwitchingAnalyzer());
        var report = await service.RunAsync("admin");

        Assert.Equal("mixed", report.Provider);
        Assert.False(report.GatePassed);
        Assert.Null(report.BaselineAccuracyPercent);
        Assert.Throws<InvalidOperationException>(() => service.PromoteLastAsBaseline("admin"));
    }

    [Fact]
    public async Task An_All_Unstructured_Run_Cannot_Become_A_Baseline()
    {
        var service = Service(new ProseAnalyzer());
        var report = await service.RunAsync("admin");

        Assert.Equal(0, report.AccuracyPercent);
        var ex = Assert.Throws<InvalidOperationException>(() => service.PromoteLastAsBaseline("admin"));
        Assert.Contains("schema-invalid", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Baseline_That_Cannot_Be_Saved_Is_Not_Active_And_The_Failure_Is_Audited()
    {
        var service = Service(new ReplayAnalyzer("llama-z"));
        await service.RunAsync("admin");
        Directory.CreateDirectory(Path.Combine(_dir, "ai_eval_baselines.json.tmp"));   // the temp file can't be written

        Assert.Throws<InvalidOperationException>(() => service.PromoteLastAsBaseline("admin"));
        Assert.Null((await Service(new ReplayAnalyzer("llama-z")).RunAsync("admin")).BaselineAccuracyPercent);
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(50);
        Assert.Contains(ledger, e => e.EventName == "AI.EVAL_BASELINE_FAILED");
    }
}
