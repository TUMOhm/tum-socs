// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class ClickHouseRetentionSyncTests : IDisposable
{
    private readonly string _tempDir;

    public ClickHouseRetentionSyncTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"tum_ch_ttl_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class RecordingHttpMessageHandler : HttpMessageHandler
    {
        public List<string> Bodies { get; } = new();
        public HttpStatusCode StatusToReturn { get; set; } = HttpStatusCode.OK;
        public string ResponseBody { get; set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : string.Empty;
            Bodies.Add(body);
            return new HttpResponseMessage(StatusToReturn)
            {
                Content = new StringContent(ResponseBody)
            };
        }
    }

    private sealed class SpyRetentionSyncPort : IClickHouseRetentionSyncPort
    {
        public List<int> AppliedDays { get; } = new();

        public Task<ClickHouseRetentionSyncResult> ApplyRetentionDaysAsync(int retentionDays, CancellationToken cancellationToken = default)
        {
            AppliedDays.Add(retentionDays);
            return Task.FromResult(new ClickHouseRetentionSyncResult(
                Applied: true,
                Skipped: false,
                EffectiveRetentionDays: retentionDays > 0 ? Math.Max(90, retentionDays) : 0));
        }
    }

    [Fact]
    public async Task UpdateRetentionDaysAsync_ExecutesModifyTtl_AndRemoveTtlWhenZero()
    {
        var handler = new RecordingHttpMessageHandler();
        using var http = new HttpClient(handler);
        var options = new ClickHouseSinkOptions
        {
            EndpointUri = "http://localhost:8123",
            Database = "tum_siem",
            TableName = "tum_security_logs",
            RetentionDays = 90
        };
        var adapter = new ClickHouseSinkAdapter(options, http);

        await adapter.UpdateRetentionDaysAsync(365);
        await adapter.UpdateRetentionDaysAsync(0);

        Assert.Equal(2, handler.Bodies.Count);
        Assert.Equal("ALTER TABLE tum_siem.tum_security_logs MODIFY TTL toDateTime(timestamp) + INTERVAL 365 DAY DELETE;", handler.Bodies[0]);
        Assert.Equal("ALTER TABLE tum_siem.tum_security_logs REMOVE TTL;", handler.Bodies[1]);
    }

    [Fact]
    public async Task ClickHouseRetentionSyncService_ClampsFloorTo90_AndSkipsWhenUnconfigured()
    {
        var unconfigured = new ClickHouseRetentionSyncService(Options.Create(new ClickHouseStorageOptions { Endpoint = null }));
        var skipped = await unconfigured.ApplyRetentionDaysAsync(30);

        Assert.False(skipped.Applied);
        Assert.True(skipped.Skipped);
        Assert.Equal(90, skipped.EffectiveRetentionDays);
    }

    [Fact]
    public async Task ComplianceController_UpdatePolicy_TriggersClickHouseRetentionSync()
    {
        var logOptions = new TumLogOptions
        {
            StorageDirectory = _tempDir,
            WormRetentionDays = 90
        };
        var siemOptions = Options.Create(new SiemServerOptions
        {
            StorageDirectory = _tempDir,
            WormRetentionDays = 90,
            MaxWormRetentionDays = 3650
        });
        var ledger = new TamperProofLogChain(logOptions);
        var spy = new SpyRetentionSyncPort();
        var controller = new ComplianceController(logOptions, new TumPiiSanitizer(), ledger, siemOptions, spy);

        var res = await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
        {
            WormRetentionDays = 180,
            AdvisoryMinRetentionDays = 90,
            EnableAutoPiiMasking = true
        }, CancellationToken.None);

        Assert.IsType<OkObjectResult>(res);
        Assert.Single(spy.AppliedDays);
        Assert.Equal(180, spy.AppliedDays[0]);
    }

    [Fact]
    public void SettingsController_UpdateSystemSettings_TriggersClickHouseRetentionSync()
    {
        var logOptions = new TumLogOptions
        {
            StorageDirectory = _tempDir,
            WormRetentionDays = 90
        };
        var siemOptions = Options.Create(new SiemServerOptions
        {
            StorageDirectory = _tempDir,
            WormRetentionDays = 90,
            MaxWormRetentionDays = 3650
        });
        var chOptions = Options.Create(new ClickHouseStorageOptions { RetentionDays = 90 });
        var ledger = new TamperProofLogChain(logOptions);
        var spy = new SpyRetentionSyncPort();
        var controller = new SettingsController(logOptions, siemOptions, null, null, ledger, chOptions, null, spy);

        var res = controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
        {
            WormRetentionDays = 365
        });

        Assert.IsType<OkObjectResult>(res);
        Assert.Single(spy.AppliedDays);
        Assert.Equal(365, spy.AppliedDays[0]);
    }
}
