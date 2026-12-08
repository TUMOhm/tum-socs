// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class TumLogEngineKvMaskingTests
{
    private sealed class CountingDetector : Tum.Trust.Security.Core.Interfaces.Logging.ITumThreatDetector
    {
        private readonly TumThreatDetector _inner = new();
        public int RequestCalls { get; private set; }
        public List<SecurityThreatAlert> InspectPayload(string payload, string sourceIp = "127.0.0.1") => _inner.InspectPayload(payload, sourceIp);
        public List<SecurityThreatAlert> InspectRequest(string? path, string? method, string? queryString, string? body, string sourceIp = "127.0.0.1")
        {
            RequestCalls++;
            return _inner.InspectRequest(path, method, queryString, body, sourceIp);
        }
    }

    [Fact]
    public async Task NothingMasked_DetectorGetsTheWholeRequestInOneCall()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tumlog_kv_" + Guid.NewGuid().ToString("N"));
        try
        {
            var detector = new CountingDetector();
            var engine = new TumLogEngine(threatDetector: detector, options: new TumLogOptions { StorageDirectory = dir });
            await engine.LogEventAsync("Kv.Test", LogCategory.AuditTrail, "user=alice note=<script>alert('x')</script>", clientIp: "203.0.113.7");

            Assert.Equal(1, detector.RequestCalls);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task ReplacementEvidence_MustComeFromTheSameRule_NotJustTheSameThreatType()
    {
        // The script-tag match is inside the secret; the stored copy only shows a different XSS rule (event handler).
        TumLogEntry entry = await LogPayloadAsync("token=<script>alert(1)</script> note=onerror=x");

        var scriptTag = Assert.Single(entry.SecurityThreats, t => t.MatchedPattern.Contains("script tag", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("REDACTED", scriptTag.SuspiciousSnippet);
    }

    private sealed class FailsOnMaskedRescanDetector : Tum.Trust.Security.Core.Interfaces.Logging.ITumThreatDetector
    {
        private readonly TumThreatDetector _inner = new();
        public List<SecurityThreatAlert> InspectPayload(string payload, string sourceIp = "127.0.0.1") => _inner.InspectPayload(payload, sourceIp);
        public List<SecurityThreatAlert> InspectRequest(string? path, string? method, string? queryString, string? body, string sourceIp = "127.0.0.1") =>
            body?.Contains("[REDACTED]", StringComparison.Ordinal) == true
                ? throw new InvalidOperationException("custom detector failed")
                : _inner.InspectRequest(path, method, queryString, body, sourceIp);
    }

    [Fact]
    public async Task FailingEvidenceRescan_DoesNotLoseTheEntryOrTheAlert()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tumlog_kv_" + Guid.NewGuid().ToString("N"));
        try
        {
            var engine = new TumLogEngine(threatDetector: new FailsOnMaskedRescanDetector(), options: new TumLogOptions { StorageDirectory = dir });
            TumLogEntry entry = await engine.LogEventAsync("Kv.Test", LogCategory.AuditTrail, "token=<script>alert(1)</script>", clientIp: "203.0.113.7");

            var xss = Assert.Single(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
            Assert.Contains("REDACTED", xss.SuspiciousSnippet);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task MatchInsideASecret_GivesWayToASafeExampleOfTheSameRule()
    {
        TumLogEntry entry = await LogPayloadAsync("token=<script>alert('secret')</script> note=<script>alert('public')</script>");

        var xss = Assert.Single(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
        Assert.Contains("public", xss.SuspiciousSnippet);
        Assert.DoesNotContain("secret", xss.SuspiciousSnippet);
    }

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
        // The alert is stored too: its evidence snippet must not carry the masked secret value.
        Assert.All(entry.SecurityThreats, t => Assert.DoesNotContain("<script>", t.SuspiciousSnippet));
    }

    [Fact]
    public async Task SecretValueAfterASpace_IsStillMasked()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice password= hunter2two next=1");

        Assert.DoesNotContain("hunter2two", entry.PayloadSanitized);
        Assert.Contains("next=1", entry.PayloadSanitized);
    }

    [Fact]
    public async Task ThreatInThePathOrAnUnmaskedField_KeepsItsSnippet()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice note=<script>alert('x')</script> token=abc123");

        var xss = Assert.Single(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
        Assert.Contains("<script>", xss.SuspiciousSnippet);
    }

    [Fact]
    public async Task ValueContainingEquals_IsStillMasked()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice token=YWJjZGVmZ2g= next=1");

        Assert.DoesNotContain("YWJjZGVmZ2g", entry.PayloadSanitized);
        Assert.Contains("next=1", entry.PayloadSanitized);
    }

    [Theory]
    [InlineData("user=alice token= YWJjZGVmZ2g== next=1")]
    [InlineData("user=alice token= YWJjZGVmZ2g= next=1")]
    public async Task PaddedValueAfterASpace_IsStillMasked(string payload)
    {
        TumLogEntry entry = await LogPayloadAsync(payload);

        Assert.DoesNotContain("YWJjZGVmZ2g", entry.PayloadSanitized);
        Assert.Contains("next=1", entry.PayloadSanitized);
    }

    [Fact]
    public async Task DecodedEvidenceFromAnUnmaskedField_IsKept_WhenAnUnrelatedSecretIsMasked()
    {
        TumLogEntry entry = await LogPayloadAsync("note=%3Cscript%3Ealert('x')%3C%2Fscript%3E token=abcxyz");

        var xss = Assert.Single(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
        Assert.DoesNotContain("REDACTED", xss.SuspiciousSnippet);
    }

    [Fact]
    public async Task DoublyEncodedSecret_NeverReachesTheEvidence()
    {
        // The detector decodes twice; the secret must not surface through that normalization either.
        TumLogEntry entry = await LogPayloadAsync("user=alice token=%253Cscript%253Ealert('topsecret')%253C%252Fscript%253E");

        Assert.DoesNotContain("topsecret", entry.PayloadSanitized);
        Assert.All(entry.SecurityThreats, t => Assert.DoesNotContain("topsecret", t.SuspiciousSnippet));
    }

    [Fact]
    public async Task DecodedEvidenceFromAMaskedSecret_IsRedacted()
    {
        TumLogEntry entry = await LogPayloadAsync("user=alice token=%3Cscript%3Ealert('x')%3C%2Fscript%3E");

        Assert.Contains(entry.SecurityThreats, t => t.ThreatType == ThreatType.CrossSiteScripting);
        Assert.All(entry.SecurityThreats, t => Assert.DoesNotContain("script", t.SuspiciousSnippet));
    }

    [Fact]
    public async Task PathAlert_KeepsItsSnippet_EvenWhenTheSameTextIsInsideAMaskedSecret()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tumlog_kv_" + Guid.NewGuid().ToString("N"));
        try
        {
            var engine = new TumLogEngine(options: new TumLogOptions { StorageDirectory = dir });
            TumLogEntry entry = await engine.LogAsync(new TumLogEntry
            {
                EventName = "Kv.Test",
                Category = LogCategory.AuditTrail,
                RequestPath = "/download/../../etc/passwd",
                PayloadSanitized = "token=../../etc/passwd",
                ClientIp = "203.0.113.7"
            });

            var traversal = entry.SecurityThreats.Where(t => t.ThreatType == ThreatType.PathTraversal).ToList();
            Assert.Contains(traversal, t => t.SuspiciousSnippet.Contains("..", StringComparison.Ordinal)); // path evidence kept
            Assert.DoesNotContain("etc/passwd", entry.PayloadSanitized);                               // body secret masked
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
