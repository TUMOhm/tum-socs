// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Reports Center: due schedules, delivery content, failed storage, audit retries and tenant separation.</summary>
public sealed class ReportsCenterDeliveryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "reports_delivery_" + Guid.NewGuid().ToString("N"));
    private readonly Clock _clock = new(new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero));   // a Wednesday
    private readonly Smtp _smtp = new();
    private string StoreDir => Path.Combine(_root, "store");
    private string ArchiveDir => Path.Combine(_root, "archive");
    private string TemplatesFile => Path.Combine(StoreDir, "reports_center_templates.json");
    private string SchedulesFile => Path.Combine(StoreDir, "reports_center_schedules.json");

    private readonly List<string> _links = [];

    public void Dispose()
    {
        // Links first, and only the links: a recursive delete is refused at a junction on Windows.
        foreach (string link in _links) Directory.Delete(link);
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    private ReportsCenterService Service(ITamperProofLogStorage? ledger = null, WormArchiveOptions? archive = null, string tenant = TenantIds.Default, HttpClient? s3 = null)
        => new(Options.Create(new SiemServerOptions { StorageDirectory = StoreDir }), new Persona(), wormLedger: ledger,
            alertChannels: Channels.Create(), smtpClient: _smtp, wormArchiveOptions: Options.Create(archive ?? new WormArchiveOptions { ArchiveDirectory = ArchiveDir }),
            timeProvider: _clock, tenantId: tenant, s3HttpClient: s3);

    private static SaveReportScheduleRequest Email(string template = "tpl-exec-brief", string frequency = "daily") => new()
    {
        TemplateId = template, Name = "Brief", Frequency = frequency, HourUtc = 12, DeliveryChannel = "email", EmailRecipients = ["ciso@example.co.th"]
    };

    private static SaveReportScheduleRequest Archive(string? prefix = "reports/daily") => new()
    {
        TemplateId = "tpl-exec-brief", Name = "Archive", Frequency = "daily", HourUtc = 12, DeliveryChannel = "s3", S3Prefix = prefix
    };

    private static SaveReportTemplateRequest Template(params TiptapNodeAst[] content) => new()
    {
        Name = "Mine", FontPreset = "sarabun", WindowDays = 7, Document = new TiptapDocumentAst { Content = [.. content] }
    };

    private static TiptapNodeAst Node(string type, params TiptapNodeAst[] content) => new() { Type = type, Content = [.. content] };
    private static TiptapNodeAst Text(string text) => new() { Type = "text", Text = text };

    [Theory]
    [InlineData("daily", null, null, "2026-12-23T12:00")]
    [InlineData("weekly", 3, null, "2026-12-23T12:00")]
    [InlineData("weekly", 1, null, "2026-12-28T12:00")]
    [InlineData("weekly", null, null, "2026-12-28T12:00")]
    [InlineData("monthly", null, 31, "2026-12-31T12:00")]
    [InlineData("monthly", null, 5, "2027-01-05T12:00")]
    public void Next_Run_Follows_Frequency_And_Day(string frequency, int? dayOfWeek, int? dayOfMonth, string expected)
        => Assert.Equal(DateTimeOffset.Parse(expected + "Z"), ReportsCenterService.ComputeNextRunUtc(_clock.GetUtcNow(), frequency, dayOfWeek, dayOfMonth, 12, 0));

    [Fact]
    public void Next_Run_At_The_Exact_Minute_Is_The_Following_One_And_Short_Months_Use_Their_Last_Day()
    {
        var noon = new DateTimeOffset(2027, 1, 31, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(noon.AddDays(1), ReportsCenterService.ComputeNextRunUtc(noon, "daily", null, null, 12, 0));
        Assert.Equal(noon.AddDays(7), ReportsCenterService.ComputeNextRunUtc(noon, "weekly", 0, null, 12, 0));
        Assert.Equal(new DateTimeOffset(2027, 2, 28, 12, 0, 0, TimeSpan.Zero), ReportsCenterService.ComputeNextRunUtc(noon, "monthly", null, 31, 12, 0));
    }

    [Fact]
    public async Task Due_Schedule_Is_Sent_Once_By_The_Worker_And_Moves_To_Its_Next_Run()
    {
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Email(), "admin");
        var disabled = Email(); disabled.Enabled = false;
        Assert.Null((await svc.CreateScheduleAsync(disabled, "admin")).NextRunAtUtc);

        using var worker = new ReportScheduleWorker(svc, () => [TenantIds.Default], NullLogger<ReportScheduleWorker>.Instance);
        await worker.RunOnceAsync(default);
        Assert.Empty(_smtp.Sent);

        _clock.Now = _clock.Now.AddHours(3);
        await worker.RunOnceAsync(default);
        await worker.RunOnceAsync(default);
        Assert.Single(_smtp.Sent);
        var after = svc.ListSchedules().Single(s => s.ScheduleId == schedule.ScheduleId);
        Assert.Equal(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero), after.NextRunAtUtc);
        Assert.Equal("sent", after.LastStatus);
        Assert.Equal("scheduler", Assert.Single(svc.ListDeliveryRuns()).TriggeredBy);
    }

    [Fact]
    public async Task Email_And_Archive_Deliver_The_Same_Composed_Report_With_Kpi_Values()
    {
        var svc = Service();
        var link = Text("portal"); link.Marks = [new TiptapMarkAst { Type = "link", Attrs = new TiptapMarkAttrs { Href = "https://siem.example" } }];
        var tpl = await svc.CreateTemplateAsync(Template(
            new TiptapNodeAst { Type = "heading", Attrs = new TiptapNodeAttrs { Level = 2 }, Content = [Text("สรุป")] },
            Node("paragraph", Text("See the "), link, new TiptapNodeAst { Type = "hardBreak" }, Text("next line")),
            new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "serious-alerts" } },
            new TiptapNodeAst { Type = "kpiChip", Attrs = new TiptapNodeAttrs { KpiKey = "audit-trail" } },
            Node("orderedList", Node("listItem", Node("paragraph", Text("one")), Node("bulletList", Node("listItem", Node("paragraph", Text("inner"))))), Node("listItem", Node("paragraph", Text("two")))),
            Node("blockquote", Node("paragraph", Text("quoted"))),
            new TiptapNodeAst { Type = "horizontalRule" },
            Node("table", Node("tableRow", Node("tableHeader", Node("paragraph", Text("Host"))), Node("tableCell", Node("paragraph", Text("srv-01")))))), "admin");

        var mail = await svc.CreateScheduleAsync(Email(tpl.TemplateId), "admin");
        var archive = Archive(); archive.TemplateId = tpl.TemplateId;
        var file = await svc.CreateScheduleAsync(archive, "admin");
        Assert.Equal("sent", (await svc.RunScheduleNowAsync(mail.ScheduleId, "admin")).Status);
        var run = await svc.RunScheduleNowAsync(file.ScheduleId, "admin");

        string body = Assert.Single(_smtp.Sent).Body;
        Assert.Equal(body, await File.ReadAllTextAsync(run.ArtifactLocation!));
        Assert.StartsWith(Path.GetFullPath(ArchiveDir), run.ArtifactLocation);
        Assert.Contains("Period: last 7 days", body);
        Assert.Contains("## สรุป\n\nSee the portal (https://siem.example)\nnext line\n\n* Serious security alerts: 4 [AMBER] - Four.\n\n* audit-trail: no data", body);
        Assert.Contains("1. one\n   - inner\n2. two\n\n> quoted\n\n----------\n\n| Host | srv-01 |", body);
    }

    [Fact]
    public async Task Two_Archive_Runs_In_The_Same_Second_Keep_Both_Files()
    {
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Archive(), "admin");
        System.Globalization.CultureInfo.CurrentCulture = new("th-TH");   // its calendar would write the year 2569
        var a = await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");
        var b = await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");
        Assert.NotEqual(a.ArtifactLocation, b.ArtifactLocation);
        Assert.Contains("_20261223T100000Z_", a.ArtifactLocation);
        Assert.True(File.Exists(a.ArtifactLocation) && File.Exists(b.ArtifactLocation));
    }

    [Theory]
    [InlineData(@"C:\Temp\x")]
    [InlineData("C:/Temp/x")]
    [InlineData("C:x")]
    [InlineData(@"\\host\share")]
    [InlineData("a/../b")]
    [InlineData("./a")]
    [InlineData("a//b")]
    [InlineData("a\n")]
    [InlineData("tenants/acme")]
    public async Task Unsafe_Archive_Prefix_Is_Rejected(string prefix)
    {
        // Trailing white space is trimmed, so the newline goes in the middle.
        string raw = prefix.EndsWith('\n') ? prefix + "b" : prefix;
        await Assert.ThrowsAsync<ArgumentException>(() => Service().CreateScheduleAsync(Archive(raw), "admin"));
    }

    [Fact]
    public async Task S3_Target_Receives_The_Report_Under_The_Tenant_Prefix_And_A_Refusal_Is_Failed()
    {
        var handler = new S3Stub();
        using var http = new HttpClient(handler);
        var options = new WormArchiveOptions
        {
            S3 = new S3WormArchiveOptions { Endpoint = "http://s3.test:9000", UsePathStyle = true, BucketName = "siem", AccessKeyId = "test-key", SecretAccessKey = "test-secret" }
        };
        var svc = Service(archive: options, tenant: "acme", s3: http);
        var schedule = await svc.CreateScheduleAsync(Archive(), "admin");

        var run = await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");
        Assert.Equal("sent", run.Status);
        Assert.StartsWith("s3://siem/tum-worm-archive/tenants/acme/reports/daily/tpl-exec-brief_", run.ArtifactLocation);
        var put = Assert.Single(handler.Puts);
        Assert.EndsWith(run.RunId + ".txt", put.Path);
        Assert.Contains("Serious security alerts: 4", put.Body);

        handler.Status = HttpStatusCode.Forbidden;
        Assert.Equal("failed", (await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin")).Status);

        using var target = new S3WormArchiveTarget(options.S3, http);
        await Assert.ThrowsAsync<ArgumentException>(() => target.PutObjectAsync("a/../b", [1], "text/plain"));
    }

    [Fact]
    public async Task Unreadable_Store_Is_Refused_Not_Overwritten_And_Loads_Once_Repaired()
    {
        Directory.CreateDirectory(StoreDir);
        await File.WriteAllTextAsync(TemplatesFile, "{broken");
        var svc = Service();
        Assert.Throws<IOException>(() => svc.ListTemplates());
        await Assert.ThrowsAsync<IOException>(() => svc.CreateTemplateAsync(Template(Node("paragraph")), "admin"));
        Assert.Equal("{broken", await File.ReadAllTextAsync(TemplatesFile));

        File.Delete(TemplatesFile);
        Assert.Equal(3, svc.ListTemplates().Count);
    }

    [Fact]
    public async Task Failed_Save_Leaves_Memory_Unchanged_And_Sends_Nothing()
    {
        var svc = Service();
        var tpl = await svc.CreateTemplateAsync(Template(Node("paragraph")), "admin");
        var schedule = await svc.CreateScheduleAsync(Email(), "admin");
        BlockFile(TemplatesFile);
        BlockFile(SchedulesFile);

        await Assert.ThrowsAnyAsync<Exception>(() => svc.CreateTemplateAsync(Template(Node("paragraph")), "admin"));
        await Assert.ThrowsAnyAsync<Exception>(() => svc.DeleteTemplateAsync(tpl.TemplateId, "admin"));
        await Assert.ThrowsAnyAsync<Exception>(() => svc.DeleteScheduleAsync(schedule.ScheduleId, "admin"));
        Assert.Equal(4, svc.ListTemplates().Count);
        Assert.Single(svc.ListSchedules());

        // A due run that cannot be moved to its next time is not sent.
        _clock.Now = _clock.Now.AddHours(3);
        Assert.Equal(0, await svc.RunDueSchedulesAsync());
        Assert.Empty(_smtp.Sent);
    }

    [Theory]
    [InlineData("reports_center_deliveries.json")]
    [InlineData("reports_center_schedules.json")]
    public async Task Due_Run_That_Cannot_Be_Recorded_Stays_Due_And_Is_Sent_Once_After_Recovery(string blocked)
    {
        var svc = Service();
        await svc.CreateScheduleAsync(Email(), "admin");
        _clock.Now = _clock.Now.AddHours(3);
        string file = Path.Combine(StoreDir, blocked);
        string? saved = File.Exists(file) ? await File.ReadAllTextAsync(file) : null;
        BlockFile(file);
        Assert.Equal(0, await svc.RunDueSchedulesAsync());
        Assert.Empty(_smtp.Sent);

        // A restarted server finds it still due too.
        Directory.Delete(file);
        if (saved != null) await File.WriteAllTextAsync(file, saved);
        svc = Service();
        Assert.Equal(1, await svc.RunDueSchedulesAsync());
        Assert.Equal(0, await svc.RunDueSchedulesAsync());
        Assert.Single(_smtp.Sent);
        Assert.Equal("sent", Assert.Single(svc.ListDeliveryRuns()).Status);
    }

    [Theory]
    [InlineData(TenantIds.Default, "reports")]
    [InlineData("acme", "tenants/acme")]
    public async Task Archive_Does_Not_Follow_A_Link_Below_Its_Directory(string tenant, string linked)
    {
        string outside = Path.Combine(_root, "outside");
        string link = Path.Combine(ArchiveDir, linked);
        Directory.CreateDirectory(outside);
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        Link(link, outside);
        var svc = Service(tenant: tenant);
        var schedule = await svc.CreateScheduleAsync(Archive(), "admin");
        Assert.Equal("failed", (await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin")).Status);
        Assert.Empty(Directory.EnumerateFileSystemEntries(outside));
    }

    [Fact]
    public async Task Archive_Directory_Itself_May_Be_A_Link()
    {
        string real = Path.Combine(_root, "real");
        Directory.CreateDirectory(real);
        Link(ArchiveDir, real);
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Archive(), "admin");
        Assert.Equal("sent", (await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin")).Status);
        Assert.Single(Directory.GetFiles(real, "*.txt", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Registered_Smtp_Client_Enforces_The_Configured_Allowed_Hosts()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = StoreDir,
            [ExternalNotificationOptions.SectionName + ":AllowedHosts:0"] = "allowed.invalid"
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSiemInfrastructure(configuration);
        await using var provider = services.BuildServiceProvider();
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.GetRequiredService<ISmtpDeliveryClient>()
            .SendAsync("other.invalid", 587, true, null, null, "a@example.co.th", ["b@example.co.th"], "s", "b", default));
        Assert.Contains("AllowedHosts", error.Message);
    }

    [Fact]
    public async Task Outcome_That_Cannot_Be_Stored_Still_Reports_The_Email_As_Sent()
    {
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Email(), "admin");
        _smtp.OnSend = () => { BlockFile(Path.Combine(StoreDir, "reports_center_deliveries.json")); return Task.CompletedTask; };
        var run = await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");
        Assert.Equal("sent", run.Status);
        Assert.Contains("could not be saved", run.Summary);
    }

    [Fact]
    public async Task Edits_Made_While_A_Run_Is_Sending_Are_Kept()
    {
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Email(), "admin");
        var edited = Email(); edited.EmailRecipients = ["new@example.co.th"]; edited.Enabled = false;
        _smtp.OnSend = () => svc.UpdateScheduleAsync(schedule.ScheduleId, edited, "other");
        await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");

        var after = Assert.Single(svc.ListSchedules());
        Assert.Equal("new@example.co.th", Assert.Single(after.EmailRecipients));
        Assert.False(after.Enabled);
        Assert.Equal("sent", after.LastStatus);

        _smtp.OnSend = () => svc.DeleteScheduleAsync(schedule.ScheduleId, "other");
        await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin");
        Assert.Empty(svc.ListSchedules());
    }

    [Fact]
    public async Task Interrupted_Delivery_Is_Recorded_As_Failed()
    {
        var svc = Service();
        var schedule = await svc.CreateScheduleAsync(Email(), "admin");
        _smtp.OnSend = () => throw new OperationCanceledException();
        Assert.Equal("failed", (await svc.RunScheduleNowAsync(schedule.ScheduleId, "admin")).Status);
        Assert.Equal("failed", Assert.Single(svc.ListDeliveryRuns()).Status);
    }

    [Fact]
    public async Task Audit_Entry_Survives_A_Cancelled_Request_And_A_Ledger_Outage()
    {
        var ledger = Ledger.Create(out var state);
        var svc = Service(ledger);
        using var gone = new CancellationTokenSource();
        gone.Cancel();
        await svc.CreateScheduleAsync(Email(), "admin", gone.Token);
        Assert.Equal("REPORT.SCHEDULE.CREATED", Assert.Single(state.Entries).EventName);

        state.Fail = true;
        await svc.CreateTemplateAsync(Template(Node("paragraph")), "alice");
        Assert.Single(state.Entries);
        state.Fail = false;
        await svc.RunDueSchedulesAsync();
        Assert.Equal(("REPORT.TEMPLATE.CREATED", "alice"), (state.Entries[^1].EventName, state.Entries[^1].UserId));
        await svc.RunDueSchedulesAsync();
        Assert.Equal(2, state.Entries.Count);
    }

    [Fact]
    public async Task Built_In_Used_And_Invalid_Input_Is_Refused()
    {
        var svc = Service();
        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.UpdateTemplateAsync("tpl-exec-brief", Template(Node("paragraph")), "admin"));

        var tpl = await svc.CreateTemplateAsync(Template(Node("paragraph")), "admin");
        var schedule = await svc.CreateScheduleAsync(Email(tpl.TemplateId), "admin");
        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.DeleteTemplateAsync(tpl.TemplateId, "admin"));
        await svc.DeleteScheduleAsync(schedule.ScheduleId, "admin");
        Assert.True(await svc.DeleteTemplateAsync(tpl.TemplateId, "admin"));

        var many = Email(); many.EmailRecipients = Enumerable.Range(0, 21).Select(i => $"u{i}@example.co.th").ToList();
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateScheduleAsync(many, "admin"));
        many.EmailRecipients.RemoveAt(0);
        Assert.Equal(20, (await svc.CreateScheduleAsync(many, "admin")).EmailRecipients.Count);

        var badDay = Email(frequency: "weekly"); badDay.DayOfWeek = 7;
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateScheduleAsync(badDay, "admin"));
        var badDate = Email(frequency: "monthly"); badDate.DayOfMonth = 0;
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateScheduleAsync(badDate, "admin"));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateTemplateAsync(Template(Node("paragraph", Text(""))), "admin"));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateTemplateAsync(Template(Node("paragraph", new TiptapNodeAst { Type = "text" })), "admin"));
    }

    [Fact]
    public async Task Email_Recipients_Need_The_Alert_Channel_Permission()
    {
        var svc = Service();
        var controller = new ReportsCenterController(svc, new Permissions(false))
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.CreateSchedule(Email())).StatusCode);
        var created = Assert.IsType<ReportScheduleDto>(Assert.IsType<OkObjectResult>(await controller.CreateSchedule(Archive())).Value);
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.UpdateSchedule(created.ScheduleId, Email())).StatusCode);

        var allowed = new ReportsCenterController(svc, new Permissions(true)) { ControllerContext = controller.ControllerContext };
        Assert.IsType<OkObjectResult>(await allowed.CreateSchedule(Email()));

        // What it says and when it goes out need it too, but only for email.
        var tpl = await svc.CreateTemplateAsync(Template(Node("paragraph")), "admin");
        Assert.IsType<OkObjectResult>(await controller.UpdateTemplate(tpl.TemplateId, Template(Node("paragraph"))));
        var disabled = Email(tpl.TemplateId); disabled.Enabled = false;
        var mail = await svc.CreateScheduleAsync(disabled, "admin");
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.UpdateTemplate(tpl.TemplateId, Template(Node("paragraph")))).StatusCode);
        Assert.Equal(403, Assert.IsType<ObjectResult>(await controller.RunScheduleNow(mail.ScheduleId)).StatusCode);
        Assert.Empty(_smtp.Sent);
        Assert.IsType<OkObjectResult>(await controller.RunScheduleNow(created.ScheduleId));
        Assert.IsType<NotFoundResult>(await controller.RunScheduleNow("missing"));
        Assert.IsType<OkObjectResult>(await allowed.UpdateTemplate(tpl.TemplateId, Template(Node("paragraph"))));
        Assert.IsType<OkObjectResult>(await allowed.RunScheduleNow(mail.ScheduleId));
    }

    [Fact]
    public async Task Tenants_Do_Not_See_Each_Others_Reports_And_The_Worker_Visits_Each()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = StoreDir,
            ["Siem:Tenancy:Enabled"] = "true",
            ["Siem:Kev:SyncEnabled"] = "false",
            ["Siem:WormArchive:ArchiveDirectory"] = ArchiveDir,
            ["Auth:SigningKey"] = "reports-center-signing-key-32-bytes-minimum!!!!"
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSingleton<ITenantContext>(new ScopeTenant());
        services.AddSiemInfrastructure(configuration);
        await using var provider = services.BuildServiceProvider();
        var reports = provider.GetRequiredService<IReportsCenterService>();

        string scheduleId;
        using (TenantScope.Use("acme"))
        {
            scheduleId = (await reports.CreateScheduleAsync(Archive(), "alice")).ScheduleId;
            var run = await reports.RunScheduleNowAsync(scheduleId, "alice");
            Assert.Equal("sent", run.Status);
            Assert.StartsWith(Path.Combine(Path.GetFullPath(ArchiveDir), "tenants", "acme") + Path.DirectorySeparatorChar, run.ArtifactLocation);
        }
        using (TenantScope.Use("other"))
        {
            Assert.Empty(reports.ListSchedules());
            Assert.False(await reports.DeleteScheduleAsync(scheduleId, "mallory"));
        }
        Assert.Empty(reports.ListSchedules());
        Assert.Contains("acme", IncidentSlaMonitor.PersistedTenantIds(StoreDir));
        Assert.Contains(provider.GetServices<Microsoft.Extensions.Hosting.IHostedService>(), h => h is ReportScheduleWorker);
    }

    [Fact]
    public async Task Worker_Continues_After_One_Tenant_Fails()
    {
        var svc = Service();
        await svc.CreateScheduleAsync(Email(), "admin");
        _clock.Now = _clock.Now.AddHours(3);
        using var worker = new ReportScheduleWorker(svc, () => ["not a tenant!", TenantIds.Default], NullLogger<ReportScheduleWorker>.Instance);
        await worker.RunOnceAsync(default);
        Assert.NotEmpty(_smtp.Sent);

        using var broken = new ReportScheduleWorker(svc, () => throw new IOException("disk"), NullLogger<ReportScheduleWorker>.Instance);
        await broken.RunOnceAsync(default);
    }

    /// <summary>Makes every later save of this file fail: a directory takes its place.</summary>
    private static void BlockFile(string path)
    {
        File.Delete(path);
        Directory.CreateDirectory(path);
    }

    /// <summary>A junction on Windows, where a symbolic link needs extra rights.</summary>
    private void Link(string link, string target)
    {
        _links.Add(link);
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return;
        }

        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link.Replace('/', '\\')}\" \"{target}\"") { CreateNoWindow = true, RedirectStandardOutput = true })!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class ScopeTenant : ITenantContext
    {
        public string TenantId => TenantScope.Current ?? TenantIds.Default;
    }

    private sealed class Persona : IPersonaReportService
    {
        public Task<PersonaReportResponse> BuildAsync(int windowDays = 30, CancellationToken cancellationToken = default)
            => Task.FromResult(new PersonaReportResponse
            {
                GeneratedAtUtc = new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero),
                WindowDays = windowDays,
                Executive = new ExecutiveReportDto { Kpis = [new ReportKpiDto { Key = "serious-alerts", Label = "Serious security alerts", Display = "4", Status = "amber", Meaning = "Four." }] }
            });
    }

    private sealed class Smtp : ISmtpDeliveryClient
    {
        public List<(IReadOnlyList<string> To, string Body)> Sent { get; } = [];
        public Func<Task>? OnSend { get; set; }

        public async Task SendAsync(string host, int port, bool useTls, string? username, string? password, string fromAddress, IReadOnlyList<string> toAddresses, string subject, string body, CancellationToken cancellationToken)
        {
            if (OnSend != null) await OnSend();
            Sent.Add((toAddresses, body));
        }
    }

    private sealed class S3Stub : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public List<(string Path, string Body)> Puts { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Put, request.Method);
            if (Status == HttpStatusCode.OK) Puts.Add((request.RequestUri!.AbsolutePath, await request.Content!.ReadAsStringAsync(cancellationToken)));
            return new HttpResponseMessage(Status);
        }
    }

    private sealed class Permissions(bool allow) : IAuthorizationService
    {
        private readonly AuthorizationResult _result = allow ? AuthorizationResult.Success() : AuthorizationResult.Failed();
        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource, IEnumerable<IAuthorizationRequirement> requirements) => Task.FromResult(_result);
        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource, string policyName) => Task.FromResult(_result);
    }

    public class Channels : DispatchProxy
    {
        public static IAlertChannelManagerService Create() => Create<IAlertChannelManagerService, Channels>();
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(IAlertChannelManagerService.GetEnabledDispatchChannels)
                ? new[] { new DispatchableAlertChannel { Id = "1", Type = "email", SmtpHost = "smtp.example.co.th" } }
                : throw new NotSupportedException(targetMethod.Name);
    }

    public class Ledger : DispatchProxy
    {
        public bool Fail { get; set; }
        public List<TumLogEntry> Entries { get; } = [];

        public static ITamperProofLogStorage Create(out Ledger state)
        {
            var proxy = Create<ITamperProofLogStorage, Ledger>();
            state = (Ledger)(object)proxy;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ITamperProofLogStorage.AppendEntryAsync)) throw new NotSupportedException(targetMethod.Name);
            if (Fail) return Task.FromException<TamperProofReceipt>(new IOException("ledger down"));
            ((CancellationToken)args![1]!).ThrowIfCancellationRequested();
            Entries.Add((TumLogEntry)args[0]!);
            return Task.FromResult<TamperProofReceipt>(null!);
        }
    }
}
