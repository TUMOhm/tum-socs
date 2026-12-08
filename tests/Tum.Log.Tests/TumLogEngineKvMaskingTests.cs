// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class TumLogEngineKvMaskingTests
{
    private static async Task<TumLogEntry> LogPayloadAsync(string payload)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tumlog_kv_" + Guid.NewGuid().ToString("N"));
        try
        {
            var engine = new TumLogEngine(options: new TumLogOptions { StorageDirectory = dir });
            return await engine.LogEventAsync("Kv.Test", LogCategory.AuditTrail, payload, clientIp: "203.0.113.7");
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task EmptySecretValue_DoesNotSwallowTheNextSpaceSeparatedField()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice password= request=/api/v1/status");

        Assert.Contains("request=/api/v1/status", entry.PayloadSanitized);
    }

    [Fact]
    public async Task ThreatInsideASecretValue_IsStillDetected_WhileStorageGetsTheMaskedCopy()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice token=<script>alert('x')</script>");

        Assert.DoesNotContain("<script>", entry.PayloadSanitized);   // stored copy is masked
        Assert.Contains(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
    }
}
