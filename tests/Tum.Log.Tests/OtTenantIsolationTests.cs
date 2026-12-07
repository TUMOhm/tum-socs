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
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>OT drift state and OT telemetry rows stay in the tenant whose event produced them.</summary>
public sealed class OtTenantIsolationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ot_tenancy_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    /// <summary>The tenant of the current scope, as the server's context resolves it for anonymous and background work.</summary>
    private sealed class ScopeTenant : ITenantContext
    {
        public string TenantId => TenantScope.Current ?? TenantIds.Default;
    }

    private static readonly DateTimeOffset Start = new(2026, 12, 2, 3, 0, 0, TimeSpan.Zero);

    private static TumLogEntry Sample(string device, double value, DateTimeOffset at) => new()
    {
        EventName = "OT.TELEMETRY.SAMPLE",
        ClientIp = "10.20.0.5",
        TimestampUtc = at,
        Attributes = new Dictionary<string, string>
        {
            ["device_id"] = device, ["metric_name"] = "temp_c", ["facility_zone"] = "cold-room-a",
            ["metric_value"] = value.ToString(CultureInfo.InvariantCulture)
        }
    };

    private static TenantOtDrift Drift() => new(new OtDriftDetector(), () => new OtDriftDetector(), new ScopeTenant());

    [Fact]
    public void Drift_Baselines_Reads_And_Resets_Stay_In_Their_Tenant()
    {
        var drift = Drift();

        // Same device id in two tenants, very different readings: each learns its own baseline.
        for (int i = 0; i < 40; i++)
        {
            drift.Observe(Sample("plc-07", 4.0, Start.AddSeconds(i)));
            using (TenantScope.Use("acme"))
            {
                drift.Observe(Sample("plc-07", 80.0, Start.AddSeconds(i)));
            }
        }

        var platformBaseline = Assert.Single(drift.Baselines());
        Assert.Equal(4.0, platformBaseline.Mean, 3);
        using (TenantScope.Use("acme"))
        {
            Assert.Equal(80.0, Assert.Single(drift.Baselines()).Mean, 3);

            // acme's reset drops only acme's device.
            Assert.Equal(1, drift.Reset("plc-07"));
            Assert.Empty(drift.Baselines());
        }

        Assert.Single(drift.Baselines());
        using (TenantScope.Use("other"))
        {
            Assert.Empty(drift.Baselines());
            Assert.Empty(drift.RecentAlerts());
        }
    }

    [Fact]
    public void Each_Tenants_Baselines_Persist_To_Its_Own_File()
    {
        var drift = Drift();
        for (int i = 0; i < 40; i++)
        {
            using (TenantScope.Use("acme"))
            {
                drift.Observe(Sample("acme-plc", 80.0, Start.AddSeconds(i)));
            }
        }

        string FileFor(string tenant) => Path.Combine(_dir, tenant == TenantIds.Default ? "" : Path.Combine("tenants", tenant), "ot", "drift_baselines.json");
        var persistence = new OtBaselinePersistence(drift.All, _ => null, FileFor, NullLogger<OtBaselinePersistence>.Instance);
        persistence.LoadNow();
        persistence.SaveNow();

        Assert.Contains("acme-plc", File.ReadAllText(FileFor("acme")), StringComparison.Ordinal);
        Assert.DoesNotContain("acme-plc", File.ReadAllText(FileFor(TenantIds.Default)), StringComparison.Ordinal);

        // After a restart a tenant's saved baselines are restored before its detector is first used, so the very
        // first read (or reset) sees them, and they come back into that tenant only.
        OtBaselinePersistence? restartedPersistence = null;
        var restarted = new TenantOtDrift(new OtDriftDetector(), () => new OtDriftDetector(), new ScopeTenant(), (t, d) => restartedPersistence!.Restore(t, d));
        restartedPersistence = new OtBaselinePersistence(restarted.All, _ => null, FileFor, NullLogger<OtBaselinePersistence>.Instance);
        restartedPersistence.LoadNow();
        Assert.Empty(restarted.Baselines());
        using (TenantScope.Use("acme"))
        {
            Assert.Equal("acme-plc", Assert.Single(restarted.Baselines()).DeviceId);
            Assert.Equal(1, restarted.Reset("acme-plc"));
        }

        // The reset sticks: the next tick does not bring the baseline back.
        restartedPersistence.LoadNow();
        restartedPersistence.SaveNow();
        using (TenantScope.Use("acme"))
        {
            Assert.Empty(restarted.Baselines());
        }
    }

    [Fact]
    public async Task Ot_Samples_Go_To_Their_Tenants_Table_And_A_Batch_Never_Mixes_Tenants()
    {
        var posted = new List<string>();
        var handler = new Handler(async req =>
        {
            posted.Add(Uri.UnescapeDataString(req.RequestUri!.ToString()) + " " + await req.Content!.ReadAsStringAsync());
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, AutoCreateSchema = true, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance, new ScopeTenant());

        DateTimeOffset now = DateTimeOffset.UtcNow;
        Assert.True(store.TryAppend(Sample("core-plc", 4.0, now)));
        using (TenantScope.Use("acme-th"))
        {
            Assert.True(store.TryAppend(Sample("acme-plc", 80.0, now)));
        }

        Assert.True(store.TryAppend(Sample("core-plc-2", 5.0, now)));
        await store.FlushOnceAsync(new List<TumLogEntry>(), CancellationToken.None);

        var inserts = posted.Where(p => p.Contains("INSERT INTO", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, inserts.Count);   // interleaved default/acme/default: one batch per tenant, not one per sample
        string acmeInsert = Assert.Single(inserts, p => p.Contains("INSERT INTO tum_siem.ot_telemetry_metrics_t_acme_th ", StringComparison.Ordinal));
        Assert.Contains("acme-plc", acmeInsert, StringComparison.Ordinal);
        Assert.DoesNotContain("core-plc", acmeInsert, StringComparison.Ordinal);
        string defaultInsert = Assert.Single(inserts, p => p != acmeInsert);
        Assert.Contains("INSERT INTO tum_siem.ot_telemetry_metrics ", defaultInsert, StringComparison.Ordinal);
        Assert.DoesNotContain("acme-plc", defaultInsert, StringComparison.Ordinal);
        int first = defaultInsert.IndexOf("\"core-plc\"", StringComparison.Ordinal);
        int second = defaultInsert.IndexOf("\"core-plc-2\"", StringComparison.Ordinal);
        Assert.True(first >= 0 && second >= 0, "both default-tenant samples are in the batch");
        Assert.True(first < second);   // tenant order kept
        Assert.Single(posted, p => p.Contains("CREATE TABLE IF NOT EXISTS tum_siem.ot_telemetry_metrics_t_acme_th", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Tenant_Table_That_Cannot_Be_Created_Does_Not_Hold_Up_Other_Tenants()
    {
        var posted = new List<string>();
        var handler = new Handler(async req =>
        {
            string body = await req.Content!.ReadAsStringAsync();
            posted.Add(Uri.UnescapeDataString(req.RequestUri!.ToString()) + " " + body);
            bool brokenTable = (Uri.UnescapeDataString(req.RequestUri!.ToString()) + body).Contains("CREATE TABLE IF NOT EXISTS tum_siem.ot_telemetry_metrics_t_broken", StringComparison.Ordinal);
            return new HttpResponseMessage(brokenTable ? HttpStatusCode.BadRequest : HttpStatusCode.OK);
        });
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, AutoCreateSchema = true, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance, new ScopeTenant());

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using (TenantScope.Use("broken"))
        {
            Assert.True(store.TryAppend(Sample("broken-plc", 1.0, now)));
        }

        Assert.True(store.TryAppend(Sample("core-plc", 4.0, now)));
        var pending = new List<TumLogEntry>();
        await store.FlushOnceAsync(pending, CancellationToken.None);

        // The default tenant's sample was written although the other tenant's table failed first.
        Assert.Contains(posted, p => p.Contains("INSERT INTO tum_siem.ot_telemetry_metrics ", StringComparison.Ordinal) && p.Contains("core-plc", StringComparison.Ordinal));
        Assert.DoesNotContain(posted, p => p.Contains("INSERT INTO tum_siem.ot_telemetry_metrics_t_broken", StringComparison.Ordinal));
        Assert.Empty(pending);
        Assert.Equal(0, store.DroppedSamples);   // the broken tenant's sample waits for the retry; it is not lost

        // Within the retry delay the failing table is not tried again.
        int creates = posted.Count(p => p.Contains("ot_telemetry_metrics_t_broken", StringComparison.Ordinal));
        await store.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Equal(creates, posted.Count(p => p.Contains("ot_telemetry_metrics_t_broken", StringComparison.Ordinal)));
    }

    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request);
    }
}
