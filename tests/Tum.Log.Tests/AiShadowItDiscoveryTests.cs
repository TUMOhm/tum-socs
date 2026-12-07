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
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Local LLM daemons, agent builders and MCP servers are found in agent inventory; exposed ones are reported.</summary>
public sealed class AiShadowItDiscoveryTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ai_shadow_it_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _admin;
    private HttpClient? _agent;
    private string _agentId = string.Empty;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ai_shadow_test",
            ["Auth:SigningKey"] = "ai-shadow-it-integration-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "ShadowAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(EndpointDepthController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await _admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "ShadowAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        _admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        var enrolled = await (await _admin.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "dev-ws-07", OsPlatform = "linux", AgentGroup = "default" }))
            .Content.ReadFromJsonAsync<EnrollAgentResponse>();
        _agentId = enrolled!.Agent.AgentId;
        _agent = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        _agent.DefaultRequestHeaders.Add("X-Agent-Token", enrolled.EnrollmentToken);
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        _agent?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private static AgentInventoryReportRequest Inventory(InventoryProcessDto[] processes, InventoryPortDto[] ports) => new()
    {
        OsDescription = "Ubuntu 24.04",
        Hostname = "dev-ws-07",
        Processes = processes,
        ListeningPorts = ports
    };

    private async Task<AgentInventorySnapshotDto> Report(AgentInventoryReportRequest inventory)
    {
        var resp = await _agent!.PostAsJsonAsync($"/api/agents/{_agentId}/inventory", inventory);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<AgentInventorySnapshotDto>())!;
    }

    private async Task<int> SealedEventCount(string eventName)
        => (await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(1000)).Count(e => e.EventName == eventName);

    [Fact]
    public async Task An_Exposed_Llm_Daemon_Is_High_A_Loopback_One_Is_Low_And_Ordinary_Services_Are_Ignored()
    {
        var snapshot = await Report(Inventory(
            [
                new() { Pid = 10, Name = "ollama", WorkingSetMb = 900 },
                new() { Pid = 11, Name = "llama-server", WorkingSetMb = 400 },
                new() { Pid = 12, Name = "nginx", WorkingSetMb = 40 },
            ],
            [
                new() { LocalAddress = "0.0.0.0", LocalPort = 11434 },
                new() { LocalAddress = "127.0.0.1", LocalPort = 8080 },
                new() { LocalAddress = "0.0.0.0", LocalPort = 443 },
            ]));

        Assert.Equal(2, snapshot.AiRuntimeFindings.Count);
        var ollama = snapshot.AiRuntimeFindings.Single(f => f.Runtime == "Ollama");
        Assert.True(ollama.Exposed);
        Assert.Equal("High", ollama.Severity);
        Assert.Equal("0.0.0.0:11434", ollama.ListenAddress);
        var llama = snapshot.AiRuntimeFindings.Single(f => f.Runtime == "llama.cpp server");
        Assert.False(llama.Exposed);
        Assert.Equal("Low", llama.Severity);

        var fleet = await _admin!.GetFromJsonAsync<List<AiShadowItFindingDto>>("/api/agents/ai-runtimes");
        Assert.Equal("Ollama", fleet![0].Runtime);   // exposed and highest severity first
        Assert.Equal(2, fleet.Count);

        Assert.Equal(1, await SealedEventCount("AI.SHADOW_IT.EXPOSED"));
        Assert.Equal(1, await SealedEventCount("AI.SHADOW_IT.DISCOVERED"));

        // The next unchanged inventory cycle does not report the same findings again.
        await Report(Inventory(
            [new() { Pid = 10, Name = "ollama" }, new() { Pid = 11, Name = "llama-server" }],
            [new() { LocalAddress = "0.0.0.0", LocalPort = 11434 }, new() { LocalAddress = "127.0.0.1", LocalPort = 8080 }]));
        Assert.Equal(1, await SealedEventCount("AI.SHADOW_IT.EXPOSED"));
    }

    [Fact]
    public async Task A_Distinctive_Ai_Port_Without_A_Matching_Process_Is_A_Medium_Finding()
    {
        var snapshot = await Report(Inventory(
            [new() { Pid = 20, Name = "containerd-shim" }],
            [new() { LocalAddress = "10.0.4.12", LocalPort = 11434 }, new() { LocalAddress = "::1", LocalPort = 1234 }]));

        var finding = Assert.Single(snapshot.AiRuntimeFindings);
        Assert.Equal("Ollama", finding.Runtime);
        Assert.Equal("Medium", finding.Severity);
        Assert.True(finding.Exposed);
    }

    [Fact]
    public async Task A_Plain_Server_Has_No_Ai_Runtime_Findings()
    {
        var snapshot = await Report(Inventory(
            [new() { Pid = 1, Name = "systemd" }, new() { Pid = 30, Name = "postgres" }, new() { Pid = 31, Name = "node" }],
            [new() { LocalAddress = "0.0.0.0", LocalPort = 8080 }, new() { LocalAddress = "0.0.0.0", LocalPort = 3000 }, new() { LocalAddress = "0.0.0.0", LocalPort = 8000 }]));

        Assert.Empty(snapshot.AiRuntimeFindings);
    }
}
