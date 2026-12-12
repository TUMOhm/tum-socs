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
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Audit;

namespace Tum.Trust.Security.Tests;

public sealed class WebAuditTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Concurrent_Requests_Are_All_Written_In_Chain_Order()
    {
        string dir = CreateTempDir("web_audit_concurrent");
        try
        {
            var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var svc = new WebAuditService(options, NullLogger<WebAuditService>.Instance);

            var records = await Task.WhenAll(Enumerable.Range(0, 200).Select(i => Task.Run(() => svc.RecordAsync(new WebAuditEventRecord
            {
                EventType = "WEB_API_READ",
                Username = "analyst",
                HttpMethod = "GET",
                RequestPath = $"/api/logs/query/{i}",
                StatusCode = 200,
                ClientIp = "10.0.0.7",
                Outcome = WebAuditOutcomes.Success,
                ActionSummary = $"GET /api/logs/query/{i} -> HTTP 200"
            }))));

            // Every caller returned after its line was written: the file holds all 200, each linking to the previous line.
            var lines = File.ReadAllLines(Path.Combine(dir, "web_audit_logs.jsonl"));
            Assert.Equal(200, lines.Length);
            var written = lines.Select(l => System.Text.Json.JsonDocument.Parse(l).RootElement).ToList();
            Assert.Equal(new string('0', 64), written[0].GetProperty("previousHashSha256").GetString());
            for (int i = 1; i < written.Count; i++)
            {
                Assert.Equal(written[i - 1].GetProperty("integrityHashSha256").GetString(), written[i].GetProperty("previousHashSha256").GetString());
            }

            Assert.Equal(records.Select(r => r.IntegrityHashSha256).OrderBy(h => h), written.Select(w => w.GetProperty("integrityHashSha256").GetString()).OrderBy(h => h));

            // A fresh service re-reads the file and finds the chain intact.
            var reloaded = new WebAuditService(options, NullLogger<WebAuditService>.Instance);
            var summary = reloaded.Query(new WebAuditQueryFilter { Limit = 500 });
            Assert.True(summary.Summary.HashChainValid);
            Assert.Equal(200, summary.TotalMatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task A_Failed_Write_Is_Not_Chained_Or_Shown()
    {
        string dir = CreateTempDir("web_audit_failed_write");
        try
        {
            var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var svc = new WebAuditService(options, NullLogger<WebAuditService>.Instance);
            WebAuditEventRecord Read(string path) => new()
            {
                EventType = "WEB_API_READ", Username = "analyst", HttpMethod = "GET", RequestPath = path, StatusCode = 200,
                ClientIp = "10.0.0.7", Outcome = WebAuditOutcomes.Success, ActionSummary = $"GET {path} -> HTTP 200"
            };

            var first = await svc.RecordAsync(Read("/api/one"));

            // Make the next append fail: a directory where the file should be.
            string file = Path.Combine(dir, "web_audit_logs.jsonl");
            File.Move(file, file + ".bak");
            Directory.CreateDirectory(file);
            await Assert.ThrowsAnyAsync<Exception>(() => svc.RecordAsync(Read("/api/lost")));
            Directory.Delete(file);
            File.Move(file + ".bak", file);

            var third = await svc.RecordAsync(Read("/api/three"));

            Assert.Equal(first.IntegrityHashSha256, third.PreviousHashSha256);   // the chain skips the record that was never written
            var view = svc.Query(new WebAuditQueryFilter { Limit = 50 });
            Assert.Equal(2, view.TotalMatched);
            Assert.DoesNotContain(view.Events, r => r.RequestPath == "/api/lost");
            Assert.True(new WebAuditService(options, NullLogger<WebAuditService>.Instance).Query(new WebAuditQueryFilter { Limit = 50 }).Summary.HashChainValid);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task WebAuditService_Should_Chain_Sha256_DetectTampering_MirrorToWorm_And_ExportCsv()
    {
        string dir = CreateTempDir("web_audit_chain");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            var svc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance,
                worm);

            var r1 = await svc.RecordAsync(new WebAuditEventRecord
            {
                EventType = "AUTH_LOGIN",
                Username = "admin",
                UserRole = "Administrator",
                HttpMethod = "POST",
                RequestPath = "/api/auth/login",
                StatusCode = 200,
                DurationMs = 12.5,
                ClientIp = "127.0.0.1",
                Outcome = WebAuditOutcomes.Success,
                ActionSummary = "POST /api/auth/login -> HTTP 200"
            });

            var r2 = await svc.RecordAsync(new WebAuditEventRecord
            {
                EventType = "WEB_API_MUTATION",
                Username = "=CMD|'/C calc'!A0", // Test CSV formula defense
                UserRole = "SOCAnalyst",
                HttpMethod = "POST",
                RequestPath = "/api/users",
                StatusCode = 403,
                DurationMs = 3.2,
                ClientIp = "10.0.0.5",
                Outcome = WebAuditOutcomes.Denied,
                ActionSummary = "POST /api/users -> HTTP 403"
            });

            Assert.Equal(new string('0', 64), r1.PreviousHashSha256);
            Assert.Equal(r1.IntegrityHashSha256, r2.PreviousHashSha256);
            Assert.True(r1.WormMirrored);
            Assert.True(r2.WormMirrored);

            var query = svc.Query(new WebAuditQueryFilter { Limit = 50 });
            Assert.True(query.Summary.HashChainValid);
            Assert.Equal(2, query.TotalMatched);
            Assert.Equal(1, query.Summary.DeniedCount);
            Assert.Equal(2, query.Summary.WormMirroredCount);

            // Verify mirrored WORM entries exist on disk
            var wormEntries = await worm.GetRecentEntriesAsync(50);
            Assert.True(wormEntries.Count >= 2);
            Assert.Contains(wormEntries, e => e.EventName == "WEB.AUDIT.AUTH_LOGIN" && e.UserId == "admin");

            // Export CSV must sanitize formula-prefixed username
            byte[] csvBytes = svc.Export(new WebAuditQueryFilter(), "csv");
            string csv = Encoding.UTF8.GetString(csvBytes);
            Assert.Contains("\"'=CMD", csv, StringComparison.Ordinal);

            // Reload from disk -> hash chain remains valid
            var reloaded = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance,
                worm);
            Assert.True(reloaded.Query(new WebAuditQueryFilter()).Summary.HashChainValid);

            // Tamper with JSONL file -> reload detects invalid hash chain
            string jsonlPath = Path.Combine(dir, "web_audit_logs.jsonl");
            string tampered = File.ReadAllText(jsonlPath, Encoding.UTF8).Replace("\"127.0.0.1\"", "\"8.8.8.8\"");
            File.WriteAllText(jsonlPath, tampered, Encoding.UTF8);

            var tamperedSvc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance);
            Assert.False(tamperedSvc.Query(new WebAuditQueryFilter()).Summary.HashChainValid);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData("/api/sigma/explain", 200, "Ran Sigma sandbox Test & Explain trace", "sigma:explain")]
    [InlineData("/api/sigma/explain/", 200, "Ran Sigma sandbox Test & Explain trace", "sigma:explain")]
    [InlineData("/api/sigma/explain", 400, "Sigma sandbox Test & Explain request failed (HTTP 400)", "sigma:explain")]
    [InlineData("/api/sigma/explain/", 404, "Sigma sandbox Test & Explain request failed (HTTP 404)", "sigma:explain")]
    [InlineData("/api/sigma/engine/config/dry-run", 200, "Dry-run previewed Sigma engine configuration impact", "sigma:engine-config:dry-run")]
    [InlineData("/api/sigma/engine/config/dry-run/", 200, "Dry-run previewed Sigma engine configuration impact", "sigma:engine-config:dry-run")]
    [InlineData("/api/sigma/engine/config/dry-run", 400, "Sigma engine configuration dry-run failed (HTTP 400)", "sigma:engine-config:dry-run")]
    [InlineData("/api/sigma/engine/config", 200, "Updated Sigma engine logsource routing configuration", "sigma:engine-config")]
    [InlineData("/api/sigma/rules/x", 200, "Modified Sigma detection rules", "sigma:rules")]
    public void Sigma_Diagnostic_Routes_Are_Described_By_Route_And_Outcome(string path, int status, string description, string target)
    {
        var (actual, resource) = WebAuditMiddleware.DescribeAction("POST", path, null, status);
        Assert.Equal(description, actual);
        Assert.Equal(target, resource);
    }

    [Fact]
    public async Task WebAuditMiddleware_And_Controller_Should_Capture_Actions_RedactSecrets_And_EnforceRbac()
    {
        string dir = CreateTempDir("web_audit_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_audit_test",
                ["Auth:SigningKey"] = "audit-integration-test-signing-key-32-bytes-min!!",
                ["Auth:AdminPassword"] = "AuditAdmin!2026",
                ["Auth:AnalystPassword"] = "AuditAnalyst!2026",
                ["Auth:AuditorPassword"] = "AuditAuditor!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(AuditController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            // 1. Login as analyst (captured with username=analyst)
            var analystLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "analyst",
                Password = "AuditAnalyst!2026"
            });
            Assert.Equal(HttpStatusCode.OK, analystLogin.StatusCode);
            var analystTokens = await analystLogin.Content.ReadFromJsonAsync<LoginResponse>();

            // 2. Analyst hits forbidden /api/users (403 Denied) + sensitive query redaction test
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystTokens!.Token);
            var forbiddenUsers = await client.GetAsync("/api/users?token=super-secret-jwt&safe=1");
            Assert.Equal(HttpStatusCode.Forbidden, forbiddenUsers.StatusCode);

            // Analyst cannot read web audit logs (requires audit:read)
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/audit/web")).StatusCode);

            // 3. ComplianceAuditor CAN read web audit logs and verify trail
            client.DefaultRequestHeaders.Authorization = null;
            var auditorLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "auditor",
                Password = "AuditAuditor!2026"
            });
            var auditorTokens = await auditorLogin.Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditorTokens!.Token);

            var auditResp = await client.GetAsync("/api/audit/web?limit=50");
            Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
            var auditData = await auditResp.Content.ReadFromJsonAsync<WebAuditQueryResponse>();
            Assert.NotNull(auditData);
            Assert.True(auditData!.Summary.HashChainValid);

            var loginEvent = auditData.Events.FirstOrDefault(e => e.RequestPath == "/api/auth/login" && e.Username == "analyst");
            Assert.NotNull(loginEvent);
            Assert.Equal("AUTH_LOGIN", loginEvent!.EventType);

            var deniedUsersEvent = auditData.Events.FirstOrDefault(e => e.RequestPath == "/api/users" && e.Username == "analyst");
            Assert.NotNull(deniedUsersEvent);
            Assert.Equal(403, deniedUsersEvent!.StatusCode);
            Assert.Equal(WebAuditOutcomes.Denied, deniedUsersEvent.Outcome);
            Assert.Equal("High", deniedUsersEvent.EventSeverity);
            Assert.False(string.IsNullOrWhiteSpace(deniedUsersEvent.ActionDescription));
            Assert.Contains("token=[REDACTED]", deniedUsersEvent.QueryStringMasked ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("super-secret-jwt", deniedUsersEvent.QueryStringMasked ?? string.Empty, StringComparison.Ordinal);

            // Control characters (CRLF log injection attempt) stripped from recorded UserAgent
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "TestAgent\r\nFAKE-LOG: forged");
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/audit/web?limit=10")).StatusCode);
            client.DefaultRequestHeaders.Remove("User-Agent");

            var afterUaData = await client.GetFromJsonAsync<WebAuditQueryResponse>("/api/audit/web?limit=20&includePolling=false");
            Assert.NotNull(afterUaData);
            var uaEvent = afterUaData!.Events.FirstOrDefault(e => e.RequestPath == "/api/audit/web" && (e.UserAgent?.Contains("TestAgent") ?? false));
            Assert.NotNull(uaEvent);
            Assert.DoesNotContain("\r", uaEvent!.UserAgent!, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", uaEvent.UserAgent!, StringComparison.Ordinal);

            // 4. Auditor can export CSV (and export event is WORM mirrored with OWASP fields)
            var exportResp = await client.GetAsync("/api/audit/web/export?format=csv");
            Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);
            string csvText = await exportResp.Content.ReadAsStringAsync();
            Assert.Contains("integrityHashSha256", csvText, StringComparison.Ordinal);
            Assert.Contains("eventSeverity", csvText, StringComparison.Ordinal);
            Assert.Contains("actionDescription", csvText, StringComparison.Ordinal);

            var postExportData = await client.GetFromJsonAsync<WebAuditQueryResponse>("/api/audit/web?limit=20&includePolling=false");
            var exportAudit = postExportData!.Events.FirstOrDefault(e => e.EventType == "AUDIT_LOG_EXPORTED");
            Assert.NotNull(exportAudit);
            Assert.True(exportAudit!.WormMirrored);
            Assert.Equal("High", exportAudit.EventSeverity);
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }

            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task WebAuditService_Should_Verify_Legacy_V1_Records_Alongside_V2_Records()
    {
        string dir = CreateTempDir("web_audit_legacy_v1");
        try
        {
            var ts = new DateTimeOffset(2026, 11, 20, 8, 0, 0, TimeSpan.Zero);
            string genesis = new('0', 64);
            string v1Canonical = string.Join("|",
                "evt-legacy-1",
                ts.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                "AUTH_LOGIN",
                "admin",
                "Administrator",
                "POST",
                "/api/auth/login",
                string.Empty,
                "200",
                "127.0.0.1",
                WebAuditOutcomes.Success,
                genesis);
            string v1Hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(v1Canonical))).ToLowerInvariant();

            string legacyLine = System.Text.Json.JsonSerializer.Serialize(new
            {
                eventId = "evt-legacy-1",
                timestampUtc = ts,
                eventType = "AUTH_LOGIN",
                username = "admin",
                userRole = "Administrator",
                httpMethod = "POST",
                requestPath = "/api/auth/login",
                queryStringMasked = string.Empty,
                statusCode = 200,
                clientIp = "127.0.0.1",
                outcome = WebAuditOutcomes.Success,
                previousHashSha256 = genesis,
                integrityHashSha256 = v1Hash
            });

            await File.WriteAllTextAsync(Path.Combine(dir, "web_audit_logs.jsonl"), legacyLine + "\n", Encoding.UTF8);

            var svc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance);

            var v2Record = await svc.RecordAsync(new WebAuditEventRecord
            {
                EventId = "evt-v2-1",
                TimestampUtc = ts.AddSeconds(5),
                EventType = "USER_UPDATED",
                Username = "admin",
                UserRole = "Administrator",
                HttpMethod = "PUT",
                RequestPath = "/api/users/analyst",
                ActionCategory = "Identity",
                ActionSummary = "Updated user",
                EventSeverity = "High",
                StatusCode = 200,
                ClientIp = "127.0.0.1",
                Outcome = WebAuditOutcomes.Success
            });

            Assert.Equal(2, v2Record.HashVersion);
            Assert.Equal(v1Hash, v2Record.PreviousHashSha256);

            var reloaded = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance);
            var query = reloaded.Query(new WebAuditQueryFilter { Limit = 10 });
            Assert.True(query.Summary.HashChainValid);
            Assert.Equal(2, query.Events.Count);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task WebAuditService_Should_Detect_Delimiter_Shift_Between_Summary_And_Description()
    {
        string dir = CreateTempDir("web_audit_delimiter_shift");
        try
        {
            var svc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance);

            await svc.RecordAsync(new WebAuditEventRecord
            {
                EventId = "evt-v2-delim",
                TimestampUtc = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero),
                EventType = "USER_UPDATED",
                Username = "admin",
                UserRole = "Administrator",
                HttpMethod = "PUT",
                RequestPath = "/api/users/analyst",
                ActionCategory = "Identity",
                ActionSummary = "Updated|user",
                ActionDescription = "approved",
                EventSeverity = "High",
                StatusCode = 200,
                ClientIp = "127.0.0.1",
                Outcome = WebAuditOutcomes.Success
            });

            string jsonlPath = Path.Combine(dir, "web_audit_logs.jsonl");
            string original = await File.ReadAllTextAsync(jsonlPath, Encoding.UTF8);
            string mutated = original
                .Replace("\"Updated|user\"", "\"Updated\"", StringComparison.Ordinal)
                .Replace("\"approved\"", "\"user|approved\"", StringComparison.Ordinal);
            Assert.NotEqual(original, mutated);
            await File.WriteAllTextAsync(jsonlPath, mutated, Encoding.UTF8);

            var reloaded = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance);
            Assert.False(reloaded.Query(new WebAuditQueryFilter()).Summary.HashChainValid);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData("/api/ai/analyze")]
    [InlineData("/api/ai/test")]
    public async Task AI_Calls_Are_Mirrored_To_The_WORM_Ledger(string path)
    {
        string dir = Path.Combine(Path.GetTempPath(), "webaudit_ai_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            var svc = new WebAuditService(Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<WebAuditService>.Instance, worm);

            var record = await svc.RecordAsync(new WebAuditEventRecord
            {
                EventType = "WEB_API_MUTATION",
                Username = "bob",
                UserRole = "SOCAnalyst",
                HttpMethod = "POST",
                RequestPath = path,
                StatusCode = 200,
                ClientIp = "10.0.0.5",
                Outcome = WebAuditOutcomes.Success,
                ActionSummary = $"POST {path} -> HTTP 200",
                ActionDescription = "AI analysis: provider=ollama model=m local=True events=1 piiSanitized=True promptSha256=abc"
            });

            Assert.True(record.WormMirrored);
            Assert.Contains(await worm.GetRecentEntriesAsync(10), e => e.UserId == "bob");
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private sealed class StalledWormStorage : ITamperProofLogStorage
    {
        private readonly TaskCompletionSource _appendStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completes when the mirror reached the storage: a skipped append never signals.</summary>
        public Task AppendStarted => _appendStarted.Task;

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            _appendStarted.TrySetResult();
            return new TaskCompletionSource<TamperProofReceipt>().Task; // selected, then never acknowledged: cancellation cannot reach it
        }

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    [Fact]
    public async Task A_Stalled_Worm_Mirror_Does_Not_Hold_Back_The_Durable_Audit_Record()
    {
        string dir = CreateTempDir("web_audit_mirror_stall");
        try
        {
            var stalled = new StalledWormStorage();
            var svc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance,
                stalled,
                wormMirrorWaitLimit: TimeSpan.FromMilliseconds(200));

            var pending = svc.RecordAsync(new WebAuditEventRecord
            {
                EventType = "WEB_API_MUTATION",
                Username = "bob",
                HttpMethod = "POST",
                RequestPath = "/api/users",
                StatusCode = 200,
                ClientIp = "10.0.0.5",
                Outcome = WebAuditOutcomes.Success,
                ActionSummary = "POST /api/users -> HTTP 200"
            });

            Assert.Same(pending, await Task.WhenAny(pending, Task.Delay(TimeSpan.FromSeconds(20))));
            var record = await pending;

            // The append was attempted (and stayed unacknowledged), so the return was a bounded wait, not a skipped mirror.
            Assert.True(stalled.AppendStarted.IsCompletedSuccessfully);
            Assert.Equal("bob", record.Username);
            Assert.Equal(1, svc.Query(new WebAuditQueryFilter { Limit = 10 }).TotalMatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    /// <summary>A mirror target whose acknowledgement (or failure) the test decides.</summary>
    private sealed class ControlledWormStorage : ITamperProofLogStorage
    {
        private readonly TaskCompletionSource<TamperProofReceipt> _ack = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Acknowledge() => _ack.TrySetResult(new TamperProofReceipt());
        public void Fail(Exception ex) => _ack.TrySetException(ex);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => _ack.Task;
        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private static WebAuditEventRecord MirroredMutation(string path = "/api/users") => new()
    {
        EventType = "WEB_API_MUTATION",
        Username = "bob",
        HttpMethod = "POST",
        RequestPath = path,
        StatusCode = 200,
        ClientIp = "10.0.0.5",
        Outcome = WebAuditOutcomes.Success,
        ActionSummary = $"POST {path} -> HTTP 200"
    };

    private static WebAuditService MirrorService(string dir, ITamperProofLogStorage? worm, int waitMs = 200)
        => new(Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<WebAuditService>.Instance, worm,
            wormMirrorWaitLimit: TimeSpan.FromMilliseconds(waitMs));

    private static async Task<WormMirrorDeliveryStatus?> WaitForStateAsync(WebAuditService svc, string eventId, string state)
    {
        for (int i = 0; i < 400; i++)
        {
            var current = svc.Query(new WebAuditQueryFilter { Limit = 50 }).Events.Single(e => e.EventId == eventId).WormMirror;
            if (current?.State == state)
            {
                return current;
            }

            await Task.Delay(25);
        }

        return svc.Query(new WebAuditQueryFilter { Limit = 50 }).Events.Single(e => e.EventId == eventId).WormMirror;
    }

    [Fact]
    public async Task The_Returned_Record_Carries_The_Mirror_Outcome_Even_When_It_Left_The_Query_Cache()
    {
        string dir = CreateTempDir("web_audit_mirror_evicted");
        try
        {
            var worm = new ControlledWormStorage();
            var svc = new WebAuditService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<WebAuditService>.Instance,
                worm,
                wormMirrorWaitLimit: TimeSpan.FromSeconds(10))
            {
                MaxInMemoryRecords = 1   // the second record evicts the first while the first still awaits its mirror
            };

            var first = svc.RecordAsync(MirroredMutation("/api/users") with { EventId = "first" });
            var second = svc.RecordAsync(MirroredMutation("/api/users") with { EventId = "second" });

            // Wait until the second record is durable (visible), which has pushed the first out of the cache.
            for (int i = 0; i < 400 && svc.Query(new WebAuditQueryFilter { Limit = 10 }).Events.All(e => e.EventId != "second"); i++)
            {
                await Task.Delay(25);
            }

            var cached = svc.Query(new WebAuditQueryFilter { Limit = 10 }).Events;
            Assert.DoesNotContain(cached, e => e.EventId == "first");

            worm.Acknowledge();
            var firstRecord = await first;
            var secondRecord = await second;

            Assert.NotNull(firstRecord.WormMirror);
            Assert.Equal(WormMirrorStates.Confirmed, firstRecord.WormMirror!.State);
            Assert.Equal(WormMirrorStates.Confirmed, secondRecord.WormMirror!.State);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    /// <summary>A mirror target that hands each append its own acknowledgement, in call order.</summary>
    private sealed class PerAppendWormStorage : ITamperProofLogStorage
    {
        private readonly List<TaskCompletionSource<TamperProofReceipt>> _appends = new();

        public TaskCompletionSource<TamperProofReceipt> Append(int index)
        {
            lock (_appends)
            {
                return _appends[index];
            }
        }

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            var tcs = new TaskCompletionSource<TamperProofReceipt>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_appends)
            {
                _appends.Add(tcs);
            }

            return tcs.Task;
        }

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    [Fact]
    public async Task A_Late_Mirror_Outcome_Lands_On_Its_Own_Record_When_Two_Records_Share_An_EventId()
    {
        string dir = CreateTempDir("web_audit_mirror_dup_eventid");
        try
        {
            var worm = new PerAppendWormStorage();
            var svc = MirrorService(dir, worm, waitMs: 100);

            // First record: its append is never acknowledged within the wait, so it is returned Unconfirmed.
            var first = await svc.RecordAsync(MirroredMutation() with { EventId = "dup" });
            Assert.Equal(WormMirrorStates.Unconfirmed, first.WormMirror!.State);

            // Second record, same EventId: acknowledged.
            var secondTask = svc.RecordAsync(MirroredMutation() with { EventId = "dup" });
            for (int i = 0; i < 400; i++)
            {
                try { worm.Append(1).TrySetResult(new TamperProofReceipt()); break; }
                catch (ArgumentOutOfRangeException) { await Task.Delay(25); }
            }

            var second = await secondTask;
            Assert.Equal(WormMirrorStates.Confirmed, second.WormMirror!.State);
            Assert.NotEqual(first.IntegrityHashSha256, second.IntegrityHashSha256);

            // The first append now faults late: its outcome belongs to the first record only.
            worm.Append(0).TrySetException(new IOException("late fault"));

            WormMirrorDeliveryStatus? firstStatus = null;
            WormMirrorDeliveryStatus? secondStatus = null;
            for (int i = 0; i < 400; i++)
            {
                var events = svc.Query(new WebAuditQueryFilter { Limit = 50 }).Events;
                firstStatus = events.Single(e => e.IntegrityHashSha256 == first.IntegrityHashSha256).WormMirror;
                secondStatus = events.Single(e => e.IntegrityHashSha256 == second.IntegrityHashSha256).WormMirror;
                if (firstStatus?.LastError == "mirror_append_failed")
                {
                    break;
                }

                await Task.Delay(25);
            }

            Assert.Equal(WormMirrorStates.Unconfirmed, firstStatus!.State);
            Assert.Equal("mirror_append_failed", firstStatus.LastError);
            Assert.Equal(WormMirrorStates.Confirmed, secondStatus!.State);
            Assert.Null(secondStatus.LastError);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task Mirror_Delivery_Status_Is_Confirmed_Only_After_The_Ledger_Acknowledges()
    {
        string dir = CreateTempDir("web_audit_mirror_confirmed");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            var svc = MirrorService(dir, worm, waitMs: 5000);

            var record = await svc.RecordAsync(MirroredMutation());

            Assert.True(record.WormMirrored); // intent, as before
            Assert.NotNull(record.WormMirror);
            Assert.Equal(WormMirrorStates.Confirmed, record.WormMirror!.State);
            Assert.Equal(1, record.WormMirror.AttemptCount);
            Assert.NotNull(record.WormMirror.LastAttemptUtc);
            Assert.Null(record.WormMirror.LastError);

            var query = svc.Query(new WebAuditQueryFilter { Limit = 10 });
            Assert.Equal(WormMirrorStates.Confirmed, Assert.Single(query.Events).WormMirror!.State);
            Assert.Equal(1, query.Summary.WormMirroredCount);
            Assert.Equal(1, query.Summary.WormMirrorConfirmedCount);
            Assert.Equal(0, query.Summary.WormMirrorUndeliveredCount);
            Assert.Contains("\"state\": \"Confirmed\"", Encoding.UTF8.GetString(svc.Export(new WebAuditQueryFilter(), "json")));
            Assert.EndsWith(",\"Confirmed\"", Encoding.UTF8.GetString(svc.Export(new WebAuditQueryFilter(), "csv")).TrimEnd().Split('\n')[1]);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task Mirror_Delivery_Status_Is_Not_Applicable_When_Nothing_Is_Mirrored()
    {
        string dir = CreateTempDir("web_audit_mirror_na");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            var svc = MirrorService(dir, worm, waitMs: 5000);
            var read = MirroredMutation("/api/alerts") with { HttpMethod = "GET", EventType = "WEB_API_REQUEST", ActionSummary = "GET /api/alerts -> HTTP 200" };
            var noLedger = MirrorService(CreateTempDir("web_audit_mirror_na_noledger"), worm: null);

            var plain = await svc.RecordAsync(read);
            var withoutLedger = await noLedger.RecordAsync(MirroredMutation());

            Assert.False(plain.WormMirrored);
            Assert.Null(plain.WormMirror); // nothing tracked at record time ...
            Assert.Equal(WormMirrorStates.NotApplicable, svc.Query(new WebAuditQueryFilter()).Events.Single().WormMirror!.State); // ... reported explicitly
            Assert.False(withoutLedger.WormMirrored);
            var reported = noLedger.Query(new WebAuditQueryFilter()).Events.Single().WormMirror!;
            Assert.Equal(WormMirrorStates.NotApplicable, reported.State);
            Assert.Equal(0, reported.AttemptCount);
            Assert.Null(reported.LastAttemptUtc);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task A_Mirror_The_Ledger_Never_Acknowledged_Is_Unconfirmed_And_Becomes_Confirmed_When_It_Commits()
    {
        string dir = CreateTempDir("web_audit_mirror_unconfirmed");
        try
        {
            var controlled = new ControlledWormStorage();
            var svc = MirrorService(dir, controlled);

            var record = await svc.RecordAsync(MirroredMutation());

            // The durable intent is true, but the delivery is explicitly not confirmed.
            Assert.True(record.WormMirrored);
            Assert.Equal(WormMirrorStates.Unconfirmed, record.WormMirror!.State);
            var query = svc.Query(new WebAuditQueryFilter());
            Assert.Equal(1, query.Summary.WormMirroredCount);
            Assert.Equal(0, query.Summary.WormMirrorConfirmedCount);
            Assert.Equal(1, query.Summary.WormMirrorUndeliveredCount);

            // The append later commits: the eventual outcome replaces Unconfirmed.
            controlled.Acknowledge();
            var confirmed = await WaitForStateAsync(svc, record.EventId, WormMirrorStates.Confirmed);
            Assert.Equal(WormMirrorStates.Confirmed, confirmed!.State);
            Assert.Equal(1, svc.Query(new WebAuditQueryFilter()).Summary.WormMirrorConfirmedCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task A_Mirror_Append_That_Faulted_Is_Unconfirmed_Not_Failed_With_The_Error_Attempt_And_Time()
    {
        string dir = CreateTempDir("web_audit_mirror_failed");
        try
        {
            var controlled = new ControlledWormStorage();
            controlled.Fail(new IOException("disk full\nsecond line"));
            var svc = MirrorService(dir, controlled, waitMs: 5000);

            var record = await svc.RecordAsync(MirroredMutation());

            Assert.True(record.WormMirrored);
            // The ledger can keep the bytes when its flush and rollback both fail, so a fault never proves absence.
            Assert.Equal(WormMirrorStates.Unconfirmed, record.WormMirror!.State);
            Assert.Equal(1, record.WormMirror.AttemptCount);
            Assert.NotNull(record.WormMirror.LastAttemptUtc);
            // A fixed reason code: never the exception text, which can carry internal paths.
            Assert.Equal("mirror_append_failed", record.WormMirror.LastError);
            Assert.DoesNotContain("disk full", record.WormMirror.LastError!);

            var query = svc.Query(new WebAuditQueryFilter());
            Assert.Equal(1, query.Summary.WormMirroredCount);
            Assert.Equal(0, query.Summary.WormMirrorConfirmedCount);
            Assert.Equal(1, query.Summary.WormMirrorUndeliveredCount);
            Assert.Equal(WormMirrorStates.Unconfirmed, query.Events.Single().WormMirror!.State);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task A_Mirror_Cancelled_Before_It_Was_Written_Is_Failed()
    {
        string dir = CreateTempDir("web_audit_mirror_cancelled");
        try
        {
            var controlled = new ControlledWormStorage();
            controlled.Fail(new OperationCanceledException());
            var svc = MirrorService(dir, controlled, waitMs: 5000);

            var record = await svc.RecordAsync(MirroredMutation());

            Assert.Equal(WormMirrorStates.Failed, record.WormMirror!.State);
            Assert.Equal("mirror_append_cancelled", record.WormMirror.LastError);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task An_Acknowledged_Append_Is_Not_Returned_Until_Its_Terminal_Status_Is_Published()
    {
        string dir = CreateTempDir("web_audit_mirror_settled");
        try
        {
            var controlled = new ControlledWormStorage();
            controlled.Fail(new IOException("flush failed"));
            var logger = new BlockingMirrorLogger();
            var svc = new WebAuditService(Options.Create(new SiemServerOptions { StorageDirectory = dir }), logger, controlled,
                wormMirrorWaitLimit: TimeSpan.FromSeconds(5));

            // The ledger's task is already finished, but its outcome is still being processed (held in its log line).
            var recording = Task.Run(() => svc.RecordAsync(MirroredMutation()));
            try
            {
                Assert.True(logger.CallbackEntered.Wait(TimeSpan.FromSeconds(5)));
                await Task.Delay(200);
                Assert.False(recording.IsCompleted); // it must not return a copy that still says Pending
            }
            finally
            {
                logger.Release.Set();
            }

            var record = await recording.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(WormMirrorStates.Unconfirmed, record.WormMirror!.State);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    /// <summary>Holds the mirror outcome processing inside its own failure log line until released.</summary>
    private sealed class BlockingMirrorLogger : ILogger<WebAuditService>
    {
        public ManualResetEventSlim CallbackEntered { get; } = new(false);
        public ManualResetEventSlim Release { get; } = new(false);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (formatter(state, exception).Contains("WORM mirror append of web audit event", StringComparison.Ordinal))
            {
                CallbackEntered.Set();
                Release.Wait(TimeSpan.FromSeconds(10));
            }
        }
    }

    [Fact]
    public async Task The_Delivery_Status_Never_Enters_The_Persisted_Line_Or_The_Hash_And_Is_Unknown_After_A_Restart()
    {
        string dir = CreateTempDir("web_audit_mirror_persist");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            var svc = MirrorService(dir, worm, waitMs: 5000);
            var record = await svc.RecordAsync(MirroredMutation());
            Assert.Equal(WormMirrorStates.Confirmed, record.WormMirror!.State);

            // The JSONL line keeps its original shape: the intent flag, no delivery object.
            string line = (await File.ReadAllLinesAsync(Path.Combine(dir, "web_audit_logs.jsonl"))).Single(l => !string.IsNullOrWhiteSpace(l));
            Assert.Contains("\"wormMirrored\":true", line);
            Assert.DoesNotContain("\"wormMirror\":", line, StringComparison.Ordinal);

            // After a restart the chain still verifies and the record, whose delivery history is gone, is Unknown (not Confirmed).
            var reloaded = MirrorService(dir, worm, waitMs: 5000);
            var query = reloaded.Query(new WebAuditQueryFilter());
            Assert.True(query.Summary.HashChainValid);
            var restored = Assert.Single(query.Events);
            Assert.True(restored.WormMirrored);
            Assert.Equal(record.IntegrityHashSha256, restored.IntegrityHashSha256);
            Assert.Equal(WormMirrorStates.Unknown, restored.WormMirror!.State);
            Assert.Equal(0, query.Summary.WormMirrorConfirmedCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task A_Caller_Supplied_Delivery_Status_Is_Never_Persisted_Or_Trusted()
    {
        string dir = CreateTempDir("web_audit_mirror_supplied");
        try
        {
            var supplied = new WormMirrorDeliveryStatus { State = WormMirrorStates.Confirmed, AttemptCount = 1 };
            var svc = MirrorService(dir, worm: null);

            var record = await svc.RecordAsync(MirroredMutation() with { WormMirror = supplied });

            // Nothing mirrored it, so nothing may report it as delivered, now or after a restart.
            string path = Path.Combine(dir, "web_audit_logs.jsonl");
            string line = (await File.ReadAllLinesAsync(path)).Single(l => !string.IsNullOrWhiteSpace(l));
            Assert.DoesNotContain("\"wormMirror\":", line, StringComparison.Ordinal);
            Assert.NotEqual(WormMirrorStates.Confirmed, svc.Query(new WebAuditQueryFilter()).Events.Single().WormMirror!.State);

            // A stored status (written by an older build or edited by hand) is discarded on load; the hash is unaffected.
            string tampered = line.Replace("\"wormMirrored\":false", "\"wormMirrored\":true,\"wormMirror\":{\"state\":\"Confirmed\",\"attemptCount\":1}", StringComparison.Ordinal);
            if (tampered == line)
            {
                tampered = line.Replace("\"wormMirrored\":true", "\"wormMirrored\":true,\"wormMirror\":{\"state\":\"Confirmed\",\"attemptCount\":1}", StringComparison.Ordinal);
            }

            Assert.Contains("\"wormMirror\":", tampered, StringComparison.Ordinal);
            await File.WriteAllTextAsync(path, tampered + "\n");
            var reloaded = MirrorService(dir, worm: null);
            var query = reloaded.Query(new WebAuditQueryFilter());
            Assert.NotEqual(WormMirrorStates.Confirmed, Assert.Single(query.Events).WormMirror!.State);
            Assert.Equal(0, query.Summary.WormMirrorConfirmedCount);
            Assert.NotNull(record);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    private sealed class CapturingAuditService : Tum.Siem.Application.Ports.Audit.IWebAuditService
    {
        private readonly TaskCompletionSource<WebAuditEventRecord> _recorded = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public CancellationToken? Token { get; private set; }

        /// <summary>Completes when the middleware has called <see cref="RecordAsync"/>.</summary>
        public Task Started => _started.Task;

        /// <summary>Lets the test finish the (until then pending) audit write.</summary>
        public void CompleteRecording(WebAuditEventRecord entry) => _recorded.TrySetResult(entry);

        public Task<WebAuditEventRecord> RecordAsync(WebAuditEventRecord entry, CancellationToken cancellationToken = default)
        {
            Token = cancellationToken;
            _started.TrySetResult();
            return _recorded.Task;
        }

        public WebAuditQueryResponse Query(WebAuditQueryFilter filter) => throw new NotSupportedException();
        public byte[] Export(WebAuditQueryFilter filter, string format) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Middleware_Waits_For_Durability_Without_A_Timer_Or_The_Request_Abort_Token()
    {
        var audit = new CapturingAuditService();
        var middleware = new WebAuditMiddleware(_ => Task.CompletedTask, NullLogger<WebAuditMiddleware>.Instance);
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Request.Path = "/api/users";
        context.Request.Method = "POST";
        using var aborted = new CancellationTokenSource();
        context.RequestAborted = aborted.Token;
        aborted.Cancel(); // the client left: the audit record must still be written

        var invoking = middleware.InvokeAsync(context, audit);

        // The write is pending: a middleware that discarded its task would already be done.
        await audit.Started.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.False(invoking.IsCompleted);
        Assert.NotNull(audit.Token);
        Assert.False(audit.Token!.Value.CanBeCanceled);

        audit.CompleteRecording(new WebAuditEventRecord());
        await invoking.WaitAsync(TimeSpan.FromSeconds(20));
    }
}
