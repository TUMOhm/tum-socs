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
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>POST /api/logs/ingest/batch: many events per request, sealed in order with shared fsyncs.</summary>
public sealed class LogsBatchIngestTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "batch_ingest_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _admin;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_batch",
            ["Auth:SigningKey"] = "batch-ingest-test-signing-key-32-bytes-min!!!",
            ["Auth:AdminPassword"] = "BatchAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await _admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "BatchAdmin!2026" });
        login.EnsureSuccessStatusCode();
        _admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await login.Content.ReadFromJsonAsync<LoginResponse>())!.Token);
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private static TumLogEntry Event(int i) => new() { EventName = "BATCH.EVENT", ClientIp = "10.99.0.1", PayloadSanitized = $"batch event {i}" };

    [Fact]
    public async Task A_Batch_Is_Sealed_In_Order_And_Every_Event_Is_Answered()
    {
        var response = await _admin!.PostAsJsonAsync("/api/logs/ingest/batch", Enumerable.Range(0, 3).Select(Event).ToList());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = (await response.Content.ReadFromJsonAsync<IngestBatchHttpResponse>())!;

        Assert.Equal(3, body.Received);
        Assert.Equal(3, body.Sealed);
        Assert.Equal([0, 1, 2], body.Items.Select(i => i.Index).ToArray());
        Assert.All(body.Items, i => Assert.True(i.Sealed && !string.IsNullOrEmpty(i.LogId) && i.Error == null));

        // Sealed in list order: the ledger's newest-first view shows them reversed, one after another.
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(10);
        var mine = ledger.Where(e => e.EventName == "BATCH.EVENT").Select(e => e.PayloadSanitized).ToArray();
        Assert.Equal(["batch event 2", "batch event 1", "batch event 0"], mine);
        Assert.Equal(body.Items.Select(i => i.LogId).Reverse().ToArray(), ledger.Where(e => e.EventName == "BATCH.EVENT").Select(e => e.LogId).ToArray());
    }

    [Fact]
    public async Task Empty_Oversized_Or_Null_Holding_Batches_Are_Rejected_Before_Anything_Is_Sealed()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await _admin!.PostAsJsonAsync("/api/logs/ingest/batch", new List<TumLogEntry>())).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _admin!.PostAsJsonAsync("/api/logs/ingest/batch",
            Enumerable.Range(0, LogsController.MaxBatchSize + 1).Select(Event).ToList())).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _admin!.PostAsync("/api/logs/ingest/batch",
            new StringContent("[{\"eventName\":\"BATCH.EVENT\"}, null]", System.Text.Encoding.UTF8, "application/json"))).StatusCode);

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(10);
        Assert.DoesNotContain(ledger, e => e.EventName == "BATCH.EVENT");
    }

    [Fact]
    public async Task The_Batch_Endpoint_Needs_A_Token()
    {
        using var anonymous = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsJsonAsync("/api/logs/ingest/batch", new[] { Event(0) })).StatusCode);
    }
}
