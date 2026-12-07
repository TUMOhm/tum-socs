// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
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
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Deterministic OT drift baselines and OT hygiene alerts.</summary>
public sealed class OtDriftDetectorTests
{
    // 10:00 at the site (UTC+7) is on shift; 23:00 is off shift.
    private static readonly DateTimeOffset OnShift = new(2026, 12, 2, 3, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset OffShift = new(2026, 12, 2, 16, 0, 0, TimeSpan.Zero);

    private static OtDriftDetector Detector(params string[] authorized) => new(authorized, 8, 18, TimeSpan.FromHours(7));

    private static TumLogEntry Ot(string eventName, string device, string metric, double? value, DateTimeOffset at, string src = "10.20.0.5", string zone = "cold-room-a")
    {
        var attributes = new Dictionary<string, string> { ["device_id"] = device, ["metric_name"] = metric, ["facility_zone"] = zone };
        if (value is double v)
        {
            attributes["metric_value"] = v.ToString(CultureInfo.InvariantCulture);
        }

        return new TumLogEntry { EventName = eventName, ClientIp = src, TimestampUtc = at, Attributes = attributes };
    }

    /// <summary>A stable reading around 4.0 with a little noise.</summary>
    private static void Learn(OtDriftDetector d, int count, DateTimeOffset start)
    {
        for (int i = 0; i < count; i++)
        {
            Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 4.0 + (i % 3 - 1) * 0.1, start.AddSeconds(i))));
        }
    }

    [Fact]
    public void Nothing_Alerts_While_Learning_Even_A_Wild_Value()
    {
        var d = Detector();
        Learn(d, OtDriftDetector.MinSamples - 1, OnShift);
        Assert.Equal("learning", Assert.Single(d.Baselines()).State);

        for (int i = 0; i < 3; i++)
        {
            Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 40, OnShift.AddMinutes(5).AddSeconds(i))));
        }
    }

    [Fact]
    public void Three_Samples_Beyond_The_Threshold_With_The_Door_Closed_Raise_One_Drift_Alert()
    {
        var d = Detector();
        Learn(d, 60, OnShift);
        Assert.Equal("active", d.Baselines().Single().State);

        var first = d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(5)));
        var second = d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9.2, OnShift.AddMinutes(5).AddSeconds(1)));
        var third = d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9.1, OnShift.AddMinutes(5).AddSeconds(2)));

        Assert.Empty(first);
        Assert.Empty(second);
        var alert = Assert.Single(third);
        Assert.Equal(("drift", "High"), (alert.Kind, alert.Severity));
        Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9.1, OnShift.AddMinutes(5).AddSeconds(3))));   // once per streak
    }

    [Fact]
    public void An_Open_Door_Suppresses_Drift_And_A_Drift_Soon_After_It_Is_Reported_As_Door_Then_Drift()
    {
        var d = Detector();
        Learn(d, 60, OnShift);
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "door-1", "door_open", 1, OnShift.AddMinutes(2)));
        for (int i = 0; i < 5; i++)
        {
            Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(3).AddSeconds(i))));
        }

        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "door-1", "door_open", 0, OnShift.AddMinutes(4)));
        var alerts = Enumerable.Range(0, 3).SelectMany(i => d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(6).AddSeconds(i)))).ToList();

        Assert.Equal("door-then-drift", Assert.Single(alerts).Kind);
    }

    [Fact]
    public void A_Changed_Value_Against_A_Constant_Baseline_Is_Drift_On_The_Third_Sample()
    {
        var d = Detector();
        for (int i = 0; i < 30; i++)
        {
            d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 4, OnShift.AddSeconds(i)));
        }

        Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 4, OnShift.AddMinutes(1))));          // same value: in range
        Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(2))));
        Assert.Empty(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(2).AddSeconds(1))));
        var alert = Assert.Single(d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(2).AddSeconds(2))));
        Assert.Contains("constant baseline", alert.Summary, StringComparison.Ordinal);
        Assert.Equal(4, d.Baselines().Single().Mean);   // the changed values did not teach the baseline
    }

    [Fact]
    public void Only_The_Door_Opening_Starts_The_Door_Window_And_Outdoor_Temp_Is_Not_A_Door()
    {
        var d = Detector();
        Learn(d, 60, OnShift);
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "door-1", "door_open", 1, OnShift.AddMinutes(1)));
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "door-1", "door_open", 1, OnShift.AddMinutes(21)));   // still open, not a new opening
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "door-1", "door_open", 0, OnShift.AddMinutes(22)));
        var alerts = Enumerable.Range(0, 3).SelectMany(i => d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(23).AddSeconds(i)))).ToList();
        Assert.Equal("drift", Assert.Single(alerts).Kind);   // the opening was 22 min earlier, outside the 15 min window

        var e = Detector();
        Learn(e, 60, OnShift);
        e.Observe(Ot("OT.TELEMETRY.SAMPLE", "wx-1", "outdoor_temp", 25, OnShift.AddMinutes(1)));   // a temperature, must not open the zone
        Assert.Single(Enumerable.Range(0, 3).SelectMany(i => e.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc-07", "temp_c", 9, OnShift.AddMinutes(2).AddSeconds(i)))));
    }

    [Fact]
    public void Baselines_With_Separators_In_Names_Do_Not_Collide()
    {
        var d = Detector();
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc|temp", "c", 1, OnShift));
        d.Observe(Ot("OT.TELEMETRY.SAMPLE", "plc", "temp|c", 2, OnShift));
        Assert.Equal(2, d.Baselines().Count);
    }

    [Theory]
    [InlineData("OT.COMMAND.WRITE")]
    [InlineData("OT.SETPOINT.CHANGE")]
    public void A_Write_From_An_Unauthorized_Host_Is_Critical(string eventName)
    {
        var d = Detector("10.20.0.5", "10.20.0.6");

        Assert.Empty(d.Observe(Ot(eventName, "plc-07", "temp_setpoint", -18, OnShift, src: "10.20.0.5")));
        Assert.Empty(d.Observe(Ot(eventName, "plc-07", "temp_setpoint", -18, OnShift, src: "::ffff:10.20.0.6")));
        var alert = Assert.Single(d.Observe(Ot(eventName, "plc-07", "temp_setpoint", -18, OnShift, src: "10.9.9.9")));
        Assert.Equal(("unauthorized-write", "Critical"), (alert.Kind, alert.Severity));
    }

    [Fact]
    public void With_No_Authorized_Controllers_Every_Write_Is_Critical()
        => Assert.Equal("Critical", Assert.Single(Detector().Observe(Ot("OT.COMMAND.WRITE", "plc-07", "fan", 1, OnShift))).Severity);

    [Fact]
    public void An_Off_Shift_Setpoint_Change_Is_High_Even_From_An_Authorized_Controller()
    {
        var d = Detector("10.20.0.5");
        Assert.Empty(d.Observe(Ot("OT.SETPOINT.CHANGE", "plc-07", "temp_setpoint", -18, OnShift)));
        var alert = Assert.Single(d.Observe(Ot("OT.SETPOINT.CHANGE", "plc-07", "temp_setpoint", -10, OffShift)));
        Assert.Equal(("off-shift-setpoint", "High"), (alert.Kind, alert.Severity));
    }

    [Fact]
    public void Baselines_Survive_A_Restart_And_A_Reset_Relearns()
    {
        var d = Detector();
        Learn(d, 40, OnShift);
        var restored = Detector();
        restored.Load(d.Baselines());
        Assert.Equal("active", restored.Baselines().Single().State);

        string file = Path.Combine(Path.GetTempPath(), "ot_baselines_" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var saver = new OtBaselinePersistence(d, null, file, NullLogger<OtBaselinePersistence>.Instance);
            saver.LoadNow();   // nothing stored yet: restored, so saving is allowed
            saver.SaveNow();
            var reloaded = Detector();
            new OtBaselinePersistence(reloaded, null, file, NullLogger<OtBaselinePersistence>.Instance).LoadNow();
            Assert.Equal(40, reloaded.Baselines().Single().Samples);
        }
        finally
        {
            File.Delete(file);
        }

        Assert.Equal(1, restored.Reset("PLC-07"));
        Assert.Empty(restored.Baselines());
    }

    [Fact]
    public void Nothing_Is_Saved_Until_The_Stored_Baselines_Were_Read_And_Restore_Merges_By_Samples()
    {
        string file = Path.Combine(Path.GetTempPath(), "ot_restore_" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var learned = Detector();
            Learn(learned, 60, OnShift);
            var writer = new OtBaselinePersistence(learned, null, file, NullLogger<OtBaselinePersistence>.Instance);
            writer.LoadNow();   // empty store: restored
            writer.SaveNow();
            string saved = File.ReadAllText(file);

            using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))   // unreadable: the restore fails
            {
                var restarted = Detector();
                Learn(restarted, 5, OnShift);   // partial relearning during the outage
                var persistence = new OtBaselinePersistence(restarted, null, file, NullLogger<OtBaselinePersistence>.Instance);
                persistence.LoadNow();
                Assert.False(persistence.Restored);
                persistence.SaveNow();   // must not overwrite the 60-sample baseline with the 5-sample one
            }

            Assert.Equal(saved, File.ReadAllText(file));
            var recovered = Detector();
            Learn(recovered, 5, OnShift);
            var retry = new OtBaselinePersistence(recovered, null, file, NullLogger<OtBaselinePersistence>.Instance);
            retry.LoadNow();
            Assert.True(retry.Restored);
            Assert.Equal(60, recovered.Baselines().Single().Samples);   // the stored baseline learned more: it wins
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void A_Malformed_Controller_Address_Stops_Start_Up()
        => Assert.Throws<InvalidOperationException>(() => Detector("10.20.0.300"));

    [Fact]
    public async Task Over_Http_An_Ingested_Unauthorized_Write_Is_Listed_And_The_Api_Enforces_Ot_Permissions()
    {
        string dir = Path.Combine(Path.GetTempPath(), "ot_drift_http_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ot",
            ["Siem:Ot:AuthorizedControllerIps:0"] = "10.20.0.5",
            ["Auth:SigningKey"] = "ot-drift-test-signing-key-32-bytes-minimum!!!",
            ["Auth:AdminPassword"] = "OtDriftAdmin!2026",
            ["Auth:AuditorPassword"] = "OtDriftAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(OtDriftController).Assembly);
        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        try
        {
            var baseUri = new Uri(app.Urls.First());
            using var anonymous = new HttpClient { BaseAddress = baseUri };
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/ot/drift/alerts")).StatusCode);

            using var auditor = await Login(baseUri, "auditor", "OtDriftAudit!2026");
            Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/ot/drift/alerts")).StatusCode);

            using var admin = await Login(baseUri, "admin", "OtDriftAdmin!2026");
            var ingest = await admin.PostAsJsonAsync("/api/logs/ingest", Ot("OT.COMMAND.WRITE", "plc-07", "temp_setpoint", -10, DateTimeOffset.UtcNow, src: "10.9.9.9"));
            Assert.Equal(HttpStatusCode.OK, ingest.StatusCode);

            var alerts = await admin.GetFromJsonAsync<List<OtDriftAlert>>("/api/ot/drift/alerts");
            var alert = Assert.Single(alerts!);
            Assert.Equal(("unauthorized-write", "Critical", "plc-07"), (alert.Kind, alert.Severity, alert.DeviceId));
            Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync("/api/ot/drift/baselines/plc-07/reset", null)).StatusCode);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    private static async Task<HttpClient> Login(Uri baseUri, string user, string password)
    {
        var client = new HttpClient { BaseAddress = baseUri };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        return client;
    }
}
