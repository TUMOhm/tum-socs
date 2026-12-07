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
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Demo and lab tools are off unless Siem:EnableDemoTools is set, and the WORM ledger has no purge endpoint.</summary>
public sealed class DemoToolsGateTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "demo_gate_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _client;

    private async Task<HttpClient> StartAsync(bool? demoTools)
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var settings = new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_demo_gate",
            ["Auth:SigningKey"] = "demo-gate-test-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = "DemoGateAdmin!2026"
        };
        if (demoTools is bool on)
        {
            settings["Siem:EnableDemoTools"] = on ? "true" : "false";
        }

        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var response = await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "DemoGateAdmin!2026" });
        response.EnsureSuccessStatusCode();
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await response.Content.ReadFromJsonAsync<LoginResponse>())!.Token);
        return _client;
    }

    private static async Task<bool> DemoFlag(HttpClient client)
        => JsonDocument.Parse(await client.GetStringAsync("/api/status")).RootElement.GetProperty("demoToolsEnabled").GetBoolean();

    public Task InitializeAsync() => Task.CompletedTask;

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

    [Fact]
    public async Task By_Default_The_Dataset_Tools_Answer_404_And_The_Console_Hides_Them()
    {
        var admin = await StartAsync(demoTools: null);   // not configured at all: a production node

        Assert.False(await DemoFlag(admin));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/api/dataset/catalog")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsJsonAsync("/api/dataset/load", new LoadDatasetRequest())).StatusCode);
    }

    [Fact]
    public async Task With_Demo_Tools_On_The_Datasets_Work_But_There_Is_Still_No_Purge()
    {
        var admin = await StartAsync(demoTools: true);

        Assert.True(await DemoFlag(admin));
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/dataset/catalog")).StatusCode);

        // The WORM ledger is never erased through the runtime API, demo mode or not.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync("/api/dataset/purge", null)).StatusCode);
        Assert.Null(typeof(DatasetController).GetMethod("PurgeForProduction"));
    }
}
