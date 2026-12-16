// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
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
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class ReportsCenterTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "reports_center_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_reports_center",
            ["Siem:Kev:SyncEnabled"] = "false",
            ["Auth:SigningKey"] = "reports-center-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = "ReportsAdmin!2026",
            ["Auth:AuditorPassword"] = "ReportsAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(ReportsCenterController).Assembly);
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

    [Fact]
    public void Validator_Accepts_Valid_Tiptap_Ast_And_Rejects_Unsafe_Nodes_Marks_And_Uris()
    {
        var valid = new TiptapDocumentAst
        {
            Type = "doc",
            Content =
            [
                new TiptapNodeAst
                {
                    Type = "heading",
                    Attrs = new TiptapNodeAttrs { Level = 1 },
                    Content = [new TiptapNodeAst { Type = "text", Text = "Monthly Brief" }]
                },
                new TiptapNodeAst
                {
                    Type = "paragraph",
                    Content =
                    [
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "Portal",
                            Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "https://siem.example.com" } }]
                        }
                    ]
                },
                new TiptapNodeAst
                {
                    Type = "kpiChip",
                    Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts", WindowDays = 30 }
                }
            ]
        };

        TiptapAstValidator.ValidateOrThrow(valid);

        var unknownNode = new TiptapDocumentAst
        {
            Type = "doc",
            Content = [new TiptapNodeAst { Type = "iframe" }]
        };
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(unknownNode));

        var unknownMark = new TiptapDocumentAst
        {
            Type = "doc",
            Content =
            [
                new TiptapNodeAst
                {
                    Type = "paragraph",
                    Content =
                    [
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "x",
                            Marks = [new TiptapMarkAst { Type = "onclick" }]
                        }
                    ]
                }
            ]
        };
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(unknownMark));

        var jsUri = new TiptapDocumentAst
        {
            Type = "doc",
            Content =
            [
                new TiptapNodeAst
                {
                    Type = "paragraph",
                    Content =
                    [
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "click",
                            Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "javascript:alert(1)" } }]
                        }
                    ]
                }
            ]
        };
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(jsUri));

        var dataHtmlUri = new TiptapDocumentAst
        {
            Type = "doc",
            Content =
            [
                new TiptapNodeAst
                {
                    Type = "paragraph",
                    Content =
                    [
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "click",
                            Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "data:text/html,<script>alert(1)</script>" } }]
                        }
                    ]
                }
            ]
        };
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(dataHtmlUri));
    }

    [Fact]
    public async Task Reports_Center_Api_Enforces_Rbac_Ast_Allowlist_Crud_Schedules_And_Csp()
    {
        using var client = new HttpClient { BaseAddress = _app!.Services.GetRequiredService<Microsoft.AspNetCore.Hosting.Server.IServer>().Features.Get<Microsoft.AspNetCore.Hosting.Server.Features.IServerAddressesFeature>()!.Addresses.Select(a => new Uri(a)).First() };

        // Login as auditor (ComplianceRead only)
        var auditorToken = await LoginAsync(client, "auditor", "ReportsAudit!2026");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditorToken);

        var overviewRes = await client.GetAsync("/api/reports/center/overview");
        Assert.Equal(HttpStatusCode.OK, overviewRes.StatusCode);
        Assert.True(overviewRes.Headers.TryGetValues("Content-Security-Policy", out var cspValues));
        string csp = string.Join(" ", cspValues);
        Assert.Contains("default-src 'self'", csp);
        Assert.Contains("script-src 'self'", csp);
        Assert.Contains("style-src 'self'", csp);
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Contains("object-src 'none'", csp);

        var overview = await overviewRes.Content.ReadFromJsonAsync<ReportsCenterOverviewDto>();
        Assert.NotNull(overview);
        Assert.Equal(3, overview!.Templates.Count);
        Assert.Contains("sarabun", overview.AvailableFontPresets);

        // Auditor cannot write templates
        var createPayload = new SaveReportTemplateRequest
        {
            Name = "Custom SME Report",
            Description = "Weekly summary",
            Audience = ReportAudiences.Custom,
            FontPreset = ReportFontPresets.Sarabun,
            WindowDays = 30,
            Document = new TiptapDocumentAst
            {
                Type = "doc",
                Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "Hello" }] }]
            }
        };
        var forbiddenRes = await client.PostAsJsonAsync("/api/reports/center/templates", createPayload);
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenRes.StatusCode);

        // Login as admin (ComplianceWrite + ComplianceRead)
        var adminToken = await LoginAsync(client, "admin", "ReportsAdmin!2026");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

        // Reject unsafe AST
        var badRes = await client.PostAsJsonAsync("/api/reports/center/templates", new SaveReportTemplateRequest
        {
            Name = "Bad",
            FontPreset = ReportFontPresets.Sarabun,
            WindowDays = 30,
            Document = new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "script" }] }
        });
        Assert.Equal(HttpStatusCode.BadRequest, badRes.StatusCode);

        // Create, Update, Delete custom template
        var createdRes = await client.PostAsJsonAsync("/api/reports/center/templates", createPayload);
        Assert.Equal(HttpStatusCode.Created, createdRes.StatusCode);
        var created = await createdRes.Content.ReadFromJsonAsync<ReportTemplateDto>();
        Assert.NotNull(created);

        createPayload.Name = "Custom SME Report v2";
        var updatedRes = await client.PutAsJsonAsync($"/api/reports/center/templates/{created!.TemplateId}", createPayload);
        Assert.Equal(HttpStatusCode.OK, updatedRes.StatusCode);

        // Built-in template cannot be deleted
        var deleteBuiltInRes = await client.DeleteAsync("/api/reports/center/templates/tpl-exec-brief");
        Assert.Equal(HttpStatusCode.BadRequest, deleteBuiltInRes.StatusCode);

        // Create schedule, run now, verify delivery log, delete schedule
        var scheduleRes = await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest
        {
            TemplateId = created.TemplateId,
            Name = "Weekly Exec Email",
            Frequency = ReportScheduleFrequencies.Weekly,
            HourUtc = 8,
            MinuteUtc = 0,
            Enabled = true,
            DeliveryChannel = ReportDeliveryChannels.Email,
            EmailRecipients = ["ciso@example.co.th"]
        });
        Assert.Equal(HttpStatusCode.OK, scheduleRes.StatusCode);
        var schedule = await scheduleRes.Content.ReadFromJsonAsync<ReportScheduleDto>();
        Assert.NotNull(schedule);

        var runRes = await client.PostAsync($"/api/reports/center/schedules/{schedule!.ScheduleId}/run", null);
        Assert.Equal(HttpStatusCode.OK, runRes.StatusCode);
        var run = await runRes.Content.ReadFromJsonAsync<ReportDeliveryRunDto>();
        Assert.NotNull(run);
        Assert.Equal(ReportDeliveryStatuses.Skipped, run!.Status);

        var delScheduleRes = await client.DeleteAsync($"/api/reports/center/schedules/{schedule.ScheduleId}");
        Assert.Equal(HttpStatusCode.NoContent, delScheduleRes.StatusCode);

        var delTplRes = await client.DeleteAsync($"/api/reports/center/templates/{created.TemplateId}");
        Assert.Equal(HttpStatusCode.NoContent, delTplRes.StatusCode);
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        var res = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        res.EnsureSuccessStatusCode();
        var body = await res.Content.ReadFromJsonAsync<LoginResponse>();
        return body!.Token;
    }
}
