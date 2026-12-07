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
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Detection-as-code dry run: candidate rules replay sealed history and the benign corpus without going live.</summary>
public sealed class SigmaBacktestTests : IAsyncLifetime
{
    private const string CandidateId = "0f0f0f0f-1111-2222-3333-444444444444";

    private static string Candidate(string contains, string id = CandidateId) => $"""
        title: Candidate path probe
        id: {id}
        status: experimental
        level: high
        logsource:
            category: webserver
        detection:
            selection:
                PayloadSanitized|contains:
                    - '{contains}'
            condition: selection
        """;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sigma_backtest_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _client;

    private static string FindRepoPath(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new DirectoryNotFoundException(relative);
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = FindRepoPath("rules"),
            ["Auth:SigningKey"] = "sigma-backtest-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = "BacktestAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(SigmaController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "BacktestAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        foreach (string payload in new[] { "GET /admin/backup.zip 404", "GET /index.html 200", "GET /admin/backup.tar 404", "GET /about 200", "GET /admin/backup.sql 404" })
        {
            Assert.Equal(HttpStatusCode.OK, (await _client.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "HTTP.REQUEST", ClientIp = "203.0.113.80", PayloadSanitized = payload })).StatusCode);
        }
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private async Task<SigmaBacktestResult> Backtest(object request)
    {
        var resp = await _client!.PostAsJsonAsync("/api/sigma/backtest", request);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<SigmaBacktestResult>())!;
    }

    [Fact]
    public async Task A_Candidate_Replays_History_With_Counts_Samples_And_A_Clean_False_Positive_Preview_Without_Going_Live()
    {
        var result = await Backtest(new { yaml = Candidate("/admin/backup") });

        Assert.Equal(1, result.RulesCompiled);
        Assert.True(result.EventsScanned >= 5);
        Assert.Equal(3, result.MatchCount);
        Assert.Equal(3, result.MatchesByRule[CandidateId]);
        Assert.Equal(3, result.Samples.Count);
        Assert.All(result.Samples, s => Assert.Equal("203.0.113.80", s.ClientIp));
        Assert.True(result.BenignCorpusSize > 0);
        Assert.Equal(0, result.BenignMatches);
        Assert.Equal(0.0, result.FalsePositiveRate);

        // The candidate never reached the live engine.
        Assert.DoesNotContain(_app!.Services.GetRequiredService<ISigmaRuleEngine>().GetRules(), r => r.Id == CandidateId);
    }

    [Fact]
    public async Task A_Too_Broad_Candidate_Shows_Its_False_Positive_Rate_And_Bounds_Are_Honoured()
    {
        var broad = await Backtest(new { yaml = Candidate("GET /") });
        Assert.True(broad.FalsePositiveRate > 0, $"benign matches {broad.BenignMatches}/{broad.BenignCorpusSize}");

        var capped = await Backtest(new { yaml = Candidate("GET /"), maxEvents = 2 });
        Assert.True(capped.Truncated);
        Assert.Equal(2, capped.EventsScanned);

        var future = await Backtest(new { yaml = Candidate("/admin/backup"), fromUtc = DateTimeOffset.UtcNow.AddDays(1) });
        Assert.Equal(0, future.EventsScanned);
        Assert.Equal(0, future.MatchCount);
    }

    [Fact]
    public async Task Invalid_Yaml_Is_Rejected()
    {
        var resp = await _client!.PostAsJsonAsync("/api/sigma/backtest", new { yaml = "title: x\ndetection: [unclosed" });
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
    }
}
