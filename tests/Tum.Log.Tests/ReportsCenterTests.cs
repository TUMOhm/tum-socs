// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Data;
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
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class ReportsCenterTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "reports_center_" + Guid.NewGuid().ToString("N"));
    private readonly string _archiveDir = Path.Combine(Path.GetTempPath(), "reports_archive_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        Directory.CreateDirectory(_archiveDir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_reports_center",
            ["Siem:Kev:SyncEnabled"] = "false",
            ["Siem:WormArchive:ArchiveDirectory"] = _archiveDir,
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
        try { Directory.Delete(_archiveDir, true); } catch { }
    }

    [Fact]
    public void Validator_Covers_Valid_Ast_And_All_Rejection_Paths()
    {
        var valid = new TiptapDocumentAst
        {
            Type = "doc",
            Content =
            [
                new TiptapNodeAst
                {
                    Type = "heading",
                    Attrs = new TiptapNodeAttrs { Level = 1, TextAlign = "center" },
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
                            Marks =
                            [
                                new TiptapMarkAst { Type = "bold" },
                                new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "https://siem.example.com" } }
                            ]
                        },
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "Relative",
                            Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "/compliance" } }]
                        },
                        new TiptapNodeAst
                        {
                            Type = "text",
                            Text = "Mail",
                            Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "mailto:soc@example.co.th" } }]
                        }
                    ]
                },
                new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts", WindowDays = 30 } },
                new TiptapNodeAst { Type = "fontPreset", Attrs = new TiptapNodeAttrs { FontPreset = ReportFontPresets.Sarabun } }
            ]
        };
        TiptapAstValidator.ValidateOrThrow(valid);

        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(null));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "bad" }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = null! }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [null!] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "iframe" }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "doc" }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "text", Text = new string('a', TiptapAstValidator.MaxTextLength + 1) }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "heading", Attrs = new TiptapNodeAttrs { Level = 9 } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "tableCell", Attrs = new TiptapNodeAttrs { Colspan = 99 } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "tableCell", Attrs = new TiptapNodeAttrs { Rowspan = 0 } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Attrs = new TiptapNodeAttrs { TextAlign = "justify" } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "kpiChip" }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts", WindowDays = 30 } }] }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "heading", Attrs = new TiptapNodeAttrs { Level = 2 }, Content = [new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts", WindowDays = 30 } }] }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "unknown" } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts", WindowDays = 999 } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "fontPreset", Attrs = new TiptapNodeAttrs { FontPreset = "comic-sans" } }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "x", Marks = [null!] }] }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "x", Marks = [new TiptapMarkAst { Type = "onclick" }] }] }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "x", Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "javascript:alert(1)" } }] }] }] }));
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "x", Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "data:text/html,<script>1</script>" } }] }] }] }));

        Assert.False(TiptapAstValidator.IsSafeLinkHref(""));
        Assert.False(TiptapAstValidator.IsSafeLinkHref("https://a.com/\nfoo"));
        Assert.False(TiptapAstValidator.IsSafeLinkHref("//evil.com"));
        Assert.False(TiptapAstValidator.IsAllowedFontPreset(null));

        // Depth > MaxDepth
        TiptapNodeAst nested = new() { Type = "paragraph" };
        for (int i = 0; i < TiptapAstValidator.MaxDepth + 2; i++)
        {
            nested = new TiptapNodeAst { Type = "blockquote", Content = [nested] };
        }
        Assert.Throws<ArgumentException>(() => TiptapAstValidator.ValidateOrThrow(new TiptapDocumentAst { Type = "doc", Content = [nested] }));
    }

    [Fact]
    public async Task Reports_Center_Api_Covers_Crud_Schedules_Archive_Delivery_And_Error_Branches()
    {
        var baseUri = _app!.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(a => new Uri(a)).First();
        using var client = new HttpClient { BaseAddress = baseUri };

        var auditorToken = await LoginAsync(client, "auditor", "ReportsAudit!2026");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditorToken);

        var overviewRes = await client.GetAsync("/api/reports/center/overview");
        Assert.Equal(HttpStatusCode.OK, overviewRes.StatusCode);
        string csp = string.Join(" ", overviewRes.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("default-src 'self'", csp);
        Assert.Contains("frame-ancestors 'none'", csp);

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/reports/center/templates")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/reports/center/templates/tpl-exec-brief")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/reports/center/templates/missing")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/reports/center/schedules")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/reports/center/deliveries")).StatusCode);

        var validPayload = new SaveReportTemplateRequest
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
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/reports/center/templates", validPayload)).StatusCode);

        var adminToken = await LoginAsync(client, "admin", "ReportsAdmin!2026");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

        // Template validation & 404 branches
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/templates", new SaveReportTemplateRequest { Name = "", FontPreset = "sarabun", Document = new TiptapDocumentAst() })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/templates", new SaveReportTemplateRequest { Name = "Bad", FontPreset = "bad-font", Document = new TiptapDocumentAst() })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync("/api/reports/center/templates/tpl-exec-brief", new SaveReportTemplateRequest { Name = "", FontPreset = "sarabun", Document = new TiptapDocumentAst() })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync("/api/reports/center/templates/missing", validPayload)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.DeleteAsync("/api/reports/center/templates/missing")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.DeleteAsync("/api/reports/center/templates/tpl-exec-brief")).StatusCode);

        var created = await (await client.PostAsJsonAsync("/api/reports/center/templates", validPayload)).Content.ReadFromJsonAsync<ReportTemplateDto>();
        Assert.NotNull(created);
        validPayload.Name = "Custom SME Report v2";
        Assert.Equal(HttpStatusCode.OK, (await client.PutAsJsonAsync($"/api/reports/center/templates/{created!.TemplateId}", validPayload)).StatusCode);

        // Schedule validation & 404 branches
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest { TemplateId = "missing", Name = "Bad", Frequency = "weekly", DeliveryChannel = "s3" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest { TemplateId = created.TemplateId, Name = "Bad", Frequency = "hourly", DeliveryChannel = "s3" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest { TemplateId = created.TemplateId, Name = "Bad", Frequency = "daily", DeliveryChannel = "sms" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest { TemplateId = created.TemplateId, Name = "Bad", Frequency = "daily", DeliveryChannel = "email", EmailRecipients = ["not-an-email"] })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync("/api/reports/center/schedules/missing", new SaveReportScheduleRequest { TemplateId = created.TemplateId, Name = "x", Frequency = "daily", DeliveryChannel = "s3" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.DeleteAsync("/api/reports/center/schedules/missing")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync("/api/reports/center/schedules/missing/run", null)).StatusCode);

        // Email schedule -> Skipped when no SMTP channel configured
        var emailSchedule = await (await client.PostAsJsonAsync("/api/reports/center/schedules", new SaveReportScheduleRequest
        {
            TemplateId = created.TemplateId,
            Name = "Weekly Exec Email",
            Frequency = ReportScheduleFrequencies.Weekly,
            HourUtc = 8,
            MinuteUtc = 0,
            Enabled = true,
            DeliveryChannel = ReportDeliveryChannels.Email,
            EmailRecipients = ["ciso@example.co.th"]
        })).Content.ReadFromJsonAsync<ReportScheduleDto>();
        Assert.NotNull(emailSchedule);

        var emailRun = await (await client.PostAsync($"/api/reports/center/schedules/{emailSchedule!.ScheduleId}/run", null)).Content.ReadFromJsonAsync<ReportDeliveryRunDto>();
        Assert.Equal(ReportDeliveryStatuses.Skipped, emailRun!.Status);

        // Update to S3/Archive channel -> Sent (writes the rendered report into _archiveDir!)
        var updateRes = await client.PutAsJsonAsync($"/api/reports/center/schedules/{emailSchedule.ScheduleId}", new SaveReportScheduleRequest
        {
            TemplateId = created.TemplateId,
            Name = "Daily Archive Export",
            Frequency = ReportScheduleFrequencies.Daily,
            HourUtc = 9,
            MinuteUtc = 30,
            Enabled = true,
            DeliveryChannel = ReportDeliveryChannels.S3,
            S3Prefix = "reports/daily"
        });
        Assert.Equal(HttpStatusCode.OK, updateRes.StatusCode);

        var archiveRun = await (await client.PostAsync($"/api/reports/center/schedules/{emailSchedule.ScheduleId}/run", null)).Content.ReadFromJsonAsync<ReportDeliveryRunDto>();
        Assert.Equal(ReportDeliveryStatuses.Sent, archiveRun!.Status);
        Assert.NotNull(archiveRun.ArtifactLocation);
        Assert.True(File.Exists(archiveRun.ArtifactLocation));

        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/reports/center/schedules/{emailSchedule.ScheduleId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/reports/center/templates/{created.TemplateId}")).StatusCode);
    }

    [Fact]
    public async Task ReportsCenterService_Smtp_Sent_And_Failed_Paths_And_PostgresRowMappers()
    {
        var smtp = new FakeSmtpClient();
        var channels = new FakeAlertChannels("smtp.example.co.th");
        var persona = _app!.Services.GetRequiredService<IPersonaReportService>();
        var wormLedger = _app.Services.GetRequiredService<Tum.Trust.Security.Core.Interfaces.Logging.ITamperProofLogStorage>();
        var dir = Path.Combine(_dir, "svc-unit");
        var svc = new ReportsCenterService(
            Options.Create(new SiemServerOptions { StorageDirectory = dir }),
            persona,
            controlPlaneStore: null,
            wormLedger: wormLedger,
            alertChannels: channels,
            smtpClient: smtp);

        var sch = await svc.CreateScheduleAsync(new SaveReportScheduleRequest
        {
            TemplateId = "tpl-exec-brief",
            Name = "SMTP Test",
            Frequency = ReportScheduleFrequencies.Daily,
            DeliveryChannel = ReportDeliveryChannels.Email,
            EmailRecipients = ["ciso@example.co.th"]
        }, "admin");

        var sentRun = await svc.RunScheduleNowAsync(sch.ScheduleId, "admin");
        Assert.Equal(ReportDeliveryStatuses.Sent, sentRun.Status);
        Assert.Equal(1, smtp.SendCount);

        smtp.ShouldThrow = true;
        var failedRun = await svc.RunScheduleNowAsync(sch.ScheduleId, "admin");
        Assert.Equal(ReportDeliveryStatuses.Failed, failedRun.Status);

        // Reload from persisted JSON files on disk
        var reloadedSvc = new ReportsCenterService(
            Options.Create(new SiemServerOptions { StorageDirectory = dir }),
            persona);
        Assert.NotEmpty(reloadedSvc.ListTemplates());
        Assert.NotEmpty(reloadedSvc.ListSchedules());
        Assert.NotEmpty(reloadedSvc.ListDeliveryRuns());

        // S3 configured but unreachable target -> failed, never reported as sent
        var s3Svc = new ReportsCenterService(
            Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "svc-s3") }),
            persona,
            wormArchiveOptions: Options.Create(new WormArchiveOptions
            {
                S3 = new Tum.Trust.Security.Infrastructure.Logging.S3WormArchiveOptions
                {
                    Endpoint = "http://127.0.0.1:1",
                    BucketName = "siem-test",
                    AccessKeyId = "test-key",
                    SecretAccessKey = "test-secret"
                }
            }));
        var s3Sch = await s3Svc.CreateScheduleAsync(new SaveReportScheduleRequest
        {
            TemplateId = "tpl-exec-brief",
            Name = "S3 Export",
            Frequency = ReportScheduleFrequencies.Monthly,
            DeliveryChannel = ReportDeliveryChannels.S3,
            S3Prefix = "reports/monthly"
        }, "admin");
        var s3Run = await s3Svc.RunScheduleNowAsync(s3Sch.ScheduleId, "admin");
        Assert.Equal(ReportDeliveryStatuses.Failed, s3Run.Status);

        // Invalid S3 prefix (..)
        await Assert.ThrowsAsync<ArgumentException>(() => s3Svc.CreateScheduleAsync(new SaveReportScheduleRequest
        {
            TemplateId = "tpl-exec-brief",
            Name = "Bad Prefix",
            Frequency = ReportScheduleFrequencies.Daily,
            DeliveryChannel = ReportDeliveryChannels.S3,
            S3Prefix = "../escape"
        }, "admin"));

        // MaxSchedules limit (50)
        for (int i = 0; i < 49; i++)
        {
            await s3Svc.CreateScheduleAsync(new SaveReportScheduleRequest
            {
                TemplateId = "tpl-exec-brief",
                Name = $"S-{i}",
                Frequency = ReportScheduleFrequencies.Daily,
                DeliveryChannel = ReportDeliveryChannels.S3
            }, "admin");
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() => s3Svc.CreateScheduleAsync(new SaveReportScheduleRequest
        {
            TemplateId = "tpl-exec-brief",
            Name = "Overflow",
            Frequency = ReportScheduleFrequencies.Daily,
            DeliveryChannel = ReportDeliveryChannels.S3
        }, "admin"));

        // Cover PostgresControlPlaneStore row-mapping helpers
        var now = new DateTime(2026, 12, 16, 5, 0, 0, DateTimeKind.Utc);
        var tplRow = PostgresControlPlaneStore.ReadReportTemplate(new FakeDataRecord(
            "tpl-1", "Name", "Desc", "executive", "sarabun", 30, "{\"type\":\"doc\",\"content\":[]}", false, "admin", now, now));
        Assert.Equal("tpl-1", tplRow.TemplateId);

        var schRow = PostgresControlPlaneStore.ReadReportSchedule(new FakeDataRecord(
            "sch-1", "tpl-1", "Weekly", "weekly", 1, null, 8, 0, true, "email", "[\"a@b.com\"]", "reports", now, now, "sent", "admin", now, now));
        Assert.Single(schRow.EmailRecipients);

        Assert.Throws<ControlPlanePersistenceException>(() => PostgresControlPlaneStore.ReadReportSchedule(new FakeDataRecord(
            "sch-bad", "tpl-1", "Weekly", "weekly", 1, null, 8, 0, true, "email", "{not-json", "reports", now, now, "sent", "admin", now, now)));

        var runRow = PostgresControlPlaneStore.ReadReportDeliveryRun(new FakeDataRecord(
            "run-1", "sch-1", "tpl-1", "email", "sent", "ok", null, "admin", now));
        Assert.Equal("run-1", runRow.RunId);
    }

    [Fact]
    public async Task Email_Authorization_Is_Enforced_Under_Lock_Including_Email_To_Archive_Downgrade()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"reports_email_auth_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var svc = new ReportsCenterService(
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                _app!.Services.GetRequiredService<IPersonaReportService>());

            var tpl = await svc.CreateTemplateAsync(new SaveReportTemplateRequest
            {
                Name = "Board Email",
                FontPreset = ReportFontPresets.Sarabun,
                WindowDays = 30,
                Document = new TiptapDocumentAst { Type = "doc", Content = [new TiptapNodeAst { Type = "paragraph", Content = [new TiptapNodeAst { Type = "text", Text = "ok" }] }] }
            }, "admin");

            var sch = await svc.CreateScheduleAsync(new SaveReportScheduleRequest
            {
                TemplateId = tpl.TemplateId,
                Name = "Weekly Mail",
                Frequency = ReportScheduleFrequencies.Weekly,
                HourUtc = 8,
                MinuteUtc = 0,
                Enabled = true,
                DeliveryChannel = ReportDeliveryChannels.Email,
                EmailRecipients = ["ciso@example.com"]
            }, "admin");

            // Caller without AlertsManage cannot downgrade an existing email schedule to S3/archive.
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => svc.UpdateScheduleAsync(sch.ScheduleId, new SaveReportScheduleRequest
            {
                TemplateId = tpl.TemplateId,
                Name = "Weekly Mail",
                Frequency = ReportScheduleFrequencies.Weekly,
                HourUtc = 8,
                MinuteUtc = 0,
                Enabled = true,
                DeliveryChannel = ReportDeliveryChannels.S3,
                S3Prefix = "reports"
            }, "compliance-only", allowEmailDelivery: false));

            var unchanged = Assert.Single(svc.ListSchedules(), s => s.ScheduleId == sch.ScheduleId);
            Assert.Equal(ReportDeliveryChannels.Email, unchanged.DeliveryChannel);

            // Caller without AlertsManage cannot modify a template used by an email schedule.
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => svc.UpdateTemplateAsync(tpl.TemplateId, new SaveReportTemplateRequest
            {
                Name = "Tampered",
                FontPreset = ReportFontPresets.Sarabun,
                WindowDays = 30,
                Document = tpl.Document
            }, "compliance-only", allowEmailDelivery: false));

            // Caller without AlertsManage cannot run an email schedule manually.
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => svc.RunScheduleNowAsync(sch.ScheduleId, "compliance-only", allowEmailDelivery: false));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        var res = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        res.EnsureSuccessStatusCode();
        var body = await res.Content.ReadFromJsonAsync<LoginResponse>();
        return body!.Token;
    }

    private sealed class FakeSmtpClient : ISmtpDeliveryClient
    {
        public int SendCount { get; private set; }
        public bool ShouldThrow { get; set; }

        public Task SendAsync(string host, int port, bool useTls, string? username, string? password, string fromAddress, IReadOnlyList<string> toAddresses, string subject, string body, CancellationToken cancellationToken)
        {
            if (ShouldThrow) throw new InvalidOperationException("Simulated SMTP failure");
            SendCount++;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeAlertChannels(string host) : IAlertChannelManagerService
    {
        public IReadOnlyList<AlertChannelDto> GetChannels() => Array.Empty<AlertChannelDto>();
        public IReadOnlyList<DispatchableAlertChannel> GetEnabledDispatchChannels() =>
        [
            new DispatchableAlertChannel { Id = "ch-1", Name = "SMTP", Type = "email", SmtpHost = host, SmtpPort = 587, SmtpUseTls = true, SmtpFromAddress = "siem@example.co.th" }
        ];
        public (AlertChannelDto? Channel, string? Error) CreateChannel(CreateAlertChannelRequest request) => throw new NotImplementedException();
        public (AlertChannelDto? Channel, string? Error) UpdateChannel(string id, UpdateAlertChannelRequest request) => throw new NotImplementedException();
        public (bool Deleted, string? Error) DeleteChannel(string id) => throw new NotImplementedException();
        public Task<(AlertChannelTestResponse? Result, string? Error)> TestChannelAsync(string id, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    }

    private sealed class FakeDataRecord(params object?[] values) : IDataRecord
    {
        public int FieldCount => values.Length;
        public object this[int i] => values[i]!;
        public object this[string name] => throw new NotImplementedException();
        public bool GetBoolean(int i) => (bool)values[i]!;
        public byte GetByte(int i) => (byte)values[i]!;
        public long GetBytes(int i, long fieldOffset, byte[]? buffer, int bufferoffset, int length) => 0;
        public char GetChar(int i) => (char)values[i]!;
        public long GetChars(int i, long fieldoffset, char[]? buffer, int bufferoffset, int length) => 0;
        public IDataReader GetData(int i) => throw new NotImplementedException();
        public string GetDataTypeName(int i) => string.Empty;
        public DateTime GetDateTime(int i) => (DateTime)values[i]!;
        public decimal GetDecimal(int i) => (decimal)values[i]!;
        public double GetDouble(int i) => (double)values[i]!;
        public Type GetFieldType(int i) => values[i]?.GetType() ?? typeof(object);
        public float GetFloat(int i) => (float)values[i]!;
        public Guid GetGuid(int i) => (Guid)values[i]!;
        public short GetInt16(int i) => (short)values[i]!;
        public int GetInt32(int i) => (int)values[i]!;
        public long GetInt64(int i) => (long)values[i]!;
        public string GetName(int i) => string.Empty;
        public int GetOrdinal(string name) => 0;
        public string GetString(int i) => (string)values[i]!;
        public object GetValue(int i) => values[i]!;
        public int GetValues(object[] values1) => 0;
        public bool IsDBNull(int i) => values[i] is null;
    }
}
