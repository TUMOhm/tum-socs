// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Models.Ebpf;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Ebpf;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Requests;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Ingestion;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// v2.0.1 Epic 1 QA Suite (TC-STOR-001 .. TC-STOR-026):
/// Core Ingestion, WORM Ledger, ClickHouse &amp; DuckDB Columnar Storage, Syslog, eBPF, and Endpoint Agent.
/// </summary>
public sealed class V201StorageQaTests : IDisposable
{
    private static readonly string[] ExpectedRotatedLines = ["rotated-1", "rotated-2"];
    private readonly List<string> _tempDirs = new();

    private string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    public void Dispose()
    {
        foreach (string dir in _tempDirs)
        {
            if (Directory.Exists(dir))
            {
                try { Directory.Delete(dir, recursive: true); } catch { }
            }
        }
    }

    private static TumLogEntry MakeEntry(string name, int idx, DateTimeOffset? ts = null) => new()
    {
        EventName = name,
        Category = LogCategory.AuditTrail,
        PayloadSanitized = $"payload-{idx}",
        ClientIp = "10.0.0.1",
        TimestampUtc = ts ?? DateTimeOffset.UtcNow
    };

    private static async Task<(WebApplication App, HttpClient Client)> StartTestServerAsync(
        string storageDir,
        Dictionary<string, string?>? extraConfig = null)
    {
        var config = new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_qa_epic1",
            ["Auth:SigningKey"] = "v201-epic1-qa-test-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "QaAdmin!2026",
            ["Auth:AnalystPassword"] = "QaAnalyst!2026",
            ["Auth:AuditorPassword"] = "QaAuditor!2026"
        };
        if (extraConfig != null)
        {
            foreach (var kv in extraConfig)
            {
                config[kv.Key] = kv.Value;
            }
        }

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(config);
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);

        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        return (app, client);
    }

    private static async Task<string> LoginAsAsync(HttpClient client, string username, string password)
    {
        client.DefaultRequestHeaders.Authorization = null;
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Username = username,
            Password = password
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(payload);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", payload!.Token);
        return payload.Token;
    }

    // =========================================================================
    // Bucket A: WORM Ledger, Fast-Seek Checkpoints & Audit Evidence
    // =========================================================================

    [Fact]
    public async Task TC_STOR_001_FastSeek_CrashLeftover_CheckpointTmp_IsIgnored_AndLoadsValidCheckpoint()
    {
        string dir = CreateTempDir("stor001");
        var options = new TumLogOptions { StorageDirectory = dir, RecentEntryCacheSize = 10 };

        var writer = new TamperProofLogChain(options);
        for (int i = 0; i < 4; i++)
        {
            await writer.AppendEntryAsync(MakeEntry($"STOR001.{i}", i));
        }

        string todayFile = Directory.GetFiles(dir, "tumlog_*.jsonl").Single();
        string[] lines = File.ReadAllLines(todayFile);
        string pastDay1 = Path.Combine(dir, $"tumlog_{DateTimeOffset.UtcNow.AddDays(-3):yyyyMMdd}.jsonl");
        File.WriteAllLines(pastDay1, lines[0..2]);
        File.WriteAllLines(todayFile, lines[2..4]);

        // First restart writes valid checkpoint for pastDay1
        var seed = new TamperProofLogChain(options);
        Assert.True(File.Exists(pastDay1 + ".checkpoint.json"));

        // Simulate crash leaving orphaned .checkpoint.json.tmp alongside valid .checkpoint.json
        File.WriteAllText(pastDay1 + ".checkpoint.json.tmp", "{\"corrupted\":true");

        var recovered = new TamperProofLogChain(options);
        Assert.True(recovered.UsedFastSeekCheckpointOnStartup);
        Assert.Equal(4, recovered.TotalEntryCount);
        Assert.True(await recovered.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task TC_STOR_002_FastSeek_BackwardWindowWarmup_SpansMultipleCompletedFiles()
    {
        string dir = CreateTempDir("stor002");
        var options = new TumLogOptions { StorageDirectory = dir, RecentEntryCacheSize = 12 };

        var writer = new TamperProofLogChain(options);
        for (int i = 0; i < 15; i++)
        {
            await writer.AppendEntryAsync(MakeEntry($"STOR002.{i:D2}", i));
        }

        string todayFile = Directory.GetFiles(dir, "tumlog_*.jsonl").Single();
        string[] lines = File.ReadAllLines(todayFile);
        Assert.Equal(15, lines.Length);

        File.WriteAllLines(Path.Combine(dir, $"tumlog_{DateTimeOffset.UtcNow.AddDays(-3):yyyyMMdd}.jsonl"), lines[0..5]);
        File.WriteAllLines(Path.Combine(dir, $"tumlog_{DateTimeOffset.UtcNow.AddDays(-2):yyyyMMdd}.jsonl"), lines[5..10]);
        File.WriteAllLines(Path.Combine(dir, $"tumlog_{DateTimeOffset.UtcNow.AddDays(-1):yyyyMMdd}.jsonl"), lines[10..15]);
        File.Delete(todayFile);

        // First restart seals checkpoints for all 3 completed files
        var first = new TamperProofLogChain(options);
        Assert.False(first.UsedFastSeekCheckpointOnStartup);
        Assert.Equal(15, first.TotalEntryCount);

        // Second restart fast-seeks using tumlog_20261203.jsonl.checkpoint.json and warms 12 entries backward across all 3 files
        var fast = new TamperProofLogChain(options);
        Assert.True(fast.UsedFastSeekCheckpointOnStartup);
        Assert.Equal(15, fast.TotalEntryCount);

        var recent = await fast.GetRecentEntriesAsync(12);
        Assert.Equal(12, recent.Count);
        var expected = Enumerable.Range(3, 12).Reverse().Select(i => $"STOR002.{i:D2}").ToArray();
        Assert.Equal(expected, recent.Select(e => e.EventName).ToArray());
    }

    [Fact]
    public async Task TC_STOR_003_LedgerPiiScrubber_InvalidatesStaleCheckpoint_AndChainVerifiesAfterRestart()
    {
        string dir = CreateTempDir("stor003");
        string backupDir = CreateTempDir("stor003_backup");
        var options = new TumLogOptions { StorageDirectory = dir, RecentEntryCacheSize = 10 };

        var writer = new TamperProofLogChain(options);
        for (int i = 0; i < 4; i++)
        {
            var entry = MakeEntry($"STOR003.{i}", i);
            if (i == 0)
            {
                entry.OutboundLeaks.Add(new OutboundLeakDetection
                {
                    LeakType = OutboundLeakType.PiiLeakagePrevented,
                    MatchedPattern = "email",
                    RedactedSnippet = "[REDACTED]"
                });
            }
            await writer.AppendEntryAsync(entry);
        }

        string todayFile = Directory.GetFiles(dir, "tumlog_*.jsonl").Single();
        string[] lines = File.ReadAllLines(todayFile);

        // Inject legacy RawSnippet property into OutboundLeaks on line 0 (RawSnippet is excluded from hash)
        lines[0] = lines[0].Replace(
            "\"RedactedSnippet\":\"[REDACTED]\"",
            "\"RedactedSnippet\":\"[REDACTED]\",\"RawSnippet\":\"user@example.com\"",
            StringComparison.Ordinal);

        string day1 = Path.Combine(dir, $"tumlog_{DateTimeOffset.UtcNow.AddDays(-3):yyyyMMdd}.jsonl");
        File.WriteAllLines(day1, lines[0..2]);
        File.WriteAllLines(todayFile, lines[2..4]);

        // Generate .checkpoint.json for day1 before scrubbing
        var seeded = new TamperProofLogChain(options);
        Assert.True(File.Exists(day1 + ".checkpoint.json"));

        // Pass verification callback: call #1 is pre-scrub (checkpoint valid -> true), call #2 is post-scrub (stale -> false)
        int verifyCalls = 0;
        bool checkedPostScrub = false;
        var scrubber = new LedgerPiiScrubber(dir, async (ledgerDir, ct) =>
        {
            verifyCalls++;
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir, RecentEntryCacheSize = 10 });
            if (verifyCalls == 2)
            {
                Assert.False(chain.UsedFastSeekCheckpointOnStartup);
                checkedPostScrub = true;
            }
            return await chain.VerifyChainIntegrityAsync(ct);
        });
        var scrubResult = await scrubber.ScrubAsync(backupDir, dryRun: false);
        Assert.True(scrubResult.Succeeded, scrubResult.Message);
        Assert.True(checkedPostScrub);
        Assert.Equal(1, scrubResult.FilesChanged);
        Assert.DoesNotContain("user@example.com", File.ReadAllText(day1));

        var restarted = new TamperProofLogChain(options);
        Assert.Equal(4, restarted.TotalEntryCount);
        Assert.True(await restarted.VerifyChainIntegrityAsync());
    }

    private sealed class MutableTenantContext : ITenantContext
    {
        public string TenantId { get; set; } = TenantIds.Default;
        public static string? Actor => "qa-tester";
        public bool IsSet => TenantId != TenantIds.Default;
    }

    [Fact]
    public async Task TC_STOR_004_TenantRoutedLedger_SealCompletedDayCheckpoints_IsIsolatedPerTenant()
    {
        string dir = CreateTempDir("stor004");
        var options = new TumLogOptions { StorageDirectory = dir, RecentEntryCacheSize = 10 };
        var defaultChain = new TamperProofLogChain(options);
        var tenantCtx = new MutableTenantContext();
        var routed = new TenantRoutedLedger(defaultChain, options, tenantCtx);

        // Append to tenant-a and tenant-b
        tenantCtx.TenantId = "tenant-a";
        await routed.AppendEntryAsync(MakeEntry("TENANT_A.0", 0));
        await routed.AppendEntryAsync(MakeEntry("TENANT_A.1", 1));
        string tenantADir = TenantRoutedLedger.TenantDirectory(dir, "tenant-a");
        string todayA = Directory.GetFiles(tenantADir, "tumlog_*.jsonl").Single();
        string[] linesA = File.ReadAllLines(todayA);
        string pastDay = $"tumlog_{DateTimeOffset.UtcNow.AddDays(-2):yyyyMMdd}.jsonl";
        File.WriteAllLines(Path.Combine(tenantADir, pastDay), new[] { linesA[0] });
        File.WriteAllLines(todayA, new[] { linesA[1] });

        tenantCtx.TenantId = "tenant-b";
        await routed.AppendEntryAsync(MakeEntry("TENANT_B.0", 0));
        await routed.AppendEntryAsync(MakeEntry("TENANT_B.1", 1));
        await routed.AppendEntryAsync(MakeEntry("TENANT_B.2", 2));
        string tenantBDir = TenantRoutedLedger.TenantDirectory(dir, "tenant-b");
        string todayB = Directory.GetFiles(tenantBDir, "tumlog_*.jsonl").Single();
        string[] linesB = File.ReadAllLines(todayB);
        File.WriteAllLines(Path.Combine(tenantBDir, pastDay), linesB[0..2]);
        File.WriteAllLines(todayB, new[] { linesB[2] });

        // Seal checkpoints on tenant-a only
        tenantCtx.TenantId = "tenant-a";
        routed.Current.SealCompletedDayCheckpoints();
        Assert.True(File.Exists(Path.Combine(tenantADir, pastDay + ".checkpoint.json")));
        Assert.False(File.Exists(Path.Combine(tenantBDir, pastDay + ".checkpoint.json")));
        Assert.False(File.Exists(Path.Combine(dir, pastDay + ".checkpoint.json")));

        // Verify tenant-b head & count are completely unaffected
        tenantCtx.TenantId = "tenant-b";
        Assert.Equal(3, routed.TotalEntryCount);
        Assert.True(await routed.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task TC_STOR_005_LedgerCheckpointController_Enforces_AuditExport_And_AuditRead_Rbac()
    {
        string dir = CreateTempDir("stor005");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                // Unauthenticated -> 401
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/audit/ledger-checkpoint", null)).StatusCode);

                // Analyst (has LogsRead, lacks AuditExport & AuditRead) -> 403 on both
                await LoginAsAsync(client, "analyst", "QaAnalyst!2026");
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/audit/ledger-checkpoint", null)).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/audit/ledger-checkpoint/verify", new SignedLedgerCheckpoint())).StatusCode);

                // Auditor (has AuditRead & AuditExport in default template, verify both or check admin vs auditor)
                // Create a checkpoint as admin (has AuditExport)
                await LoginAsAsync(client, "admin", "QaAdmin!2026");
                var createResp = await client.PostAsync("/api/audit/ledger-checkpoint", null);
                Assert.Equal(HttpStatusCode.OK, createResp.StatusCode);
                var checkpoint = await createResp.Content.ReadFromJsonAsync<SignedLedgerCheckpoint>();
                Assert.NotNull(checkpoint);

                // Auditor (has AuditRead) can verify
                await LoginAsAsync(client, "auditor", "QaAuditor!2026");
                var verifyResp = await client.PostAsJsonAsync("/api/audit/ledger-checkpoint/verify", checkpoint);
                Assert.Equal(HttpStatusCode.OK, verifyResp.StatusCode);
            }
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task TC_STOR_006_ReceiptsController_AtomicRootSnapshot_NeverLagsOrRacesUnderConcurrentWrites()
    {
        string dir = CreateTempDir("stor006");
        byte[] hmacKey = SHA256.HashData(Encoding.UTF8.GetBytes("qa-epic1-receipt-hmac-key-32bytes"));
        var receiptService = DigitalReceiptService.CreateForDirectory(dir, hmacKey);
        var controller = new ReceiptsController(receiptService);

        var committedLeaves = new List<string>(30);
        var writeTask = Task.Run(async () =>
        {
            for (int i = 0; i < 30; i++)
            {
                string receiptId = $"rcpt-{i:D3}";
                var unsigned = new ReceiptSubmissionRequest
                {
                    ReceiptId = receiptId,
                    TransactionRef = $"TXN-{i:D3}",
                    IssuerDid = "did:tum:qa:pos",
                    PayloadHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"p-{i}"))).ToLowerInvariant(),
                    SignatureHex = string.Empty,
                    SignatureAlgorithm = DigitalReceiptService.SupportedSignatureAlgorithm,
                    Timestamp = DateTime.UtcNow
                };
                var req = unsigned with { SignatureHex = receiptService.ComputeSignatureHex(unsigned) };
                var res = Assert.IsType<CreatedAtActionResult>(await controller.RecordReceipt(req, CancellationToken.None));
                using var entryDoc = JsonDocument.Parse(JsonSerializer.Serialize(res.Value));
                committedLeaves.Add(entryDoc.RootElement.GetProperty("LeafHash").GetString()!);
                await Task.Delay(1);
            }
        });

        var snapshots = new List<(string? Root, long Count)>();
        while (!writeTask.IsCompleted)
        {
            var ok = Assert.IsType<OkObjectResult>(controller.GetLedgerRoot());
            string json = JsonSerializer.Serialize(ok.Value);
            using var doc = JsonDocument.Parse(json);
            long count = doc.RootElement.GetProperty("totalReceipts").GetInt64();
            string? root = doc.RootElement.GetProperty("merkleRoot").GetString();
            snapshots.Add((root, count));
            await Task.Delay(1);
        }

        await writeTask;

        static string ComputeExpectedMerkleRoot(IReadOnlyList<string> leaves)
        {
            if (leaves.Count == 0) return new string('0', 64);
            var level = leaves.ToList();
            while (level.Count > 1)
            {
                var next = new List<string>((level.Count + 1) / 2);
                for (int i = 0; i < level.Count; i += 2)
                {
                    string left = level[i];
                    string right = (i + 1 < level.Count) ? level[i + 1] : left;
                    next.Add(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{left}:{right}"))).ToLowerInvariant());
                }
                level = next;
            }
            return level[0];
        }

        Assert.Contains(snapshots, s => s.Count < 30);

        // Final snapshot must have all 30 receipts and match expected Merkle root
        var finalOk = Assert.IsType<OkObjectResult>(controller.GetLedgerRoot());
        using var finalDoc = JsonDocument.Parse(JsonSerializer.Serialize(finalOk.Value));
        Assert.Equal(30, finalDoc.RootElement.GetProperty("totalReceipts").GetInt64());
        Assert.Equal(ComputeExpectedMerkleRoot(committedLeaves), finalDoc.RootElement.GetProperty("merkleRoot").GetString());

        for (int i = 0; i < snapshots.Count; i++)
        {
            if (i > 0) Assert.True(snapshots[i].Count >= snapshots[i - 1].Count);
            if (snapshots[i].Count > 0)
            {
                string expectedRoot = ComputeExpectedMerkleRoot(committedLeaves.Take((int)snapshots[i].Count).ToList());
                Assert.Equal(expectedRoot, snapshots[i].Root);
            }
        }
    }

    private sealed class ToggleableStubStorage : ITamperProofLogStorage
    {
        private volatile bool _shouldStall = true;
        private readonly TaskCompletionSource _stallEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool ShouldStall
        {
            get => _shouldStall;
            set => _shouldStall = value;
        }

        public Task StallEntered => _stallEntered.Task;
        public int VerifyCalls;

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);

        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref VerifyCalls);
            if (ShouldStall)
            {
                _stallEntered.TrySetResult();
                await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            }
            return true;
        }
    }

    [Fact]
    public async Task TC_STOR_007_CachedLedgerIntegrityVerifier_RecoversAfterScanTimeout()
    {
        var storage = new ToggleableStubStorage { ShouldStall = true };
        var verifier = new CachedLedgerIntegrityVerifier(
            cacheTtl: TimeSpan.FromMinutes(5),
            scanTimeout: TimeSpan.FromMilliseconds(50));

        var first = await verifier.GetChainIntegrityStatusAsync(storage, boundedWait: TimeSpan.FromMilliseconds(20));
        Assert.Equal(LedgerIntegrityVerdict.VerificationUnavailable, first);

        // Re-trigger scans until the stub enters the stall (in case thread-pool starvation cancels Task.Run); recovery deadline is sized for loaded CI runners
        var stallDeadline = DateTime.UtcNow.AddSeconds(10);
        while (!storage.StallEntered.IsCompleted && DateTime.UtcNow < stallDeadline)
        {
            await verifier.GetChainIntegrityStatusAsync(storage, boundedWait: TimeSpan.FromMilliseconds(20));
            await Task.WhenAny(storage.StallEntered, Task.Delay(25));
        }
        Assert.True(storage.StallEntered.IsCompleted, "first verification scan never entered the stall");
        storage.ShouldStall = false;
        var deadline = DateTime.UtcNow.AddSeconds(15);
        LedgerIntegrityVerdict second = LedgerIntegrityVerdict.VerificationUnavailable;
        while (DateTime.UtcNow < deadline)
        {
            second = await verifier.GetChainIntegrityStatusAsync(storage, boundedWait: TimeSpan.FromMilliseconds(200));
            if (second == LedgerIntegrityVerdict.VerifiedIntact)
            {
                break;
            }
            await Task.Delay(25);
        }

        Assert.Equal(LedgerIntegrityVerdict.VerifiedIntact, second);
        Assert.True(storage.VerifyCalls >= 2);
    }

    // =========================================================================
    // Bucket B: ClickHouse & DuckDB Columnar Storage, Partitioning & Retention
    // =========================================================================

    private sealed class DelegateHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;
        public DelegateHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
            => _handler = handler;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _handler(request, cancellationToken);
    }

    [Fact]
    public async Task TC_STOR_008_ClickHouse_MoreThan50DayBatch_PartialFailure_DoesNotAdvanceCheckpoint_AndRetrySucceeds()
    {
        string dir = CreateTempDir("stor008");
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });

        // Create 105 entries spanning 105 distinct UTC days (splits into 3 chunks: 50 + 50 + 5)
        var t0 = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        for (int i = 0; i < 105; i++)
        {
            await chain.AppendEntryAsync(MakeEntry($"CHUNK.{i:D3}", i, t0.AddDays(i)));
        }

        int insertCalls = 0;
        bool failSecondChunk = true;
        var handler = new DelegateHttpHandler((req, _) =>
        {
            string sql = Uri.UnescapeDataString(req.RequestUri?.Query ?? string.Empty);
            if (sql.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase))
            {
                int call = Interlocked.Increment(ref insertCalls);
                if (failSecondChunk && call == 2)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)
                    {
                        Content = new StringContent("Simulated chunk #2 failure")
                    });
                }
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) });
        });

        using var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = "http://localhost:8123",
            Database = "tum_siem_qa",
            TableName = "tum_security_logs",
            AutoCreateSchema = false,
            CustomHttpMessageHandler = handler
        });

        var reader = new LedgerFileReader(dir);
        string cpPath = Path.Combine(dir, "ch.checkpoint.json");
        var replicator = new ColumnarLedgerReplicator(adapter, reader, cpPath, batchSize: 200);

        await Assert.ThrowsAsync<ClickHouseRequestException>(() => replicator.ReplicateBatchAsync());
        Assert.Null(replicator.Checkpoint);

        // Reload a fresh replicator from cpPath to verify persisted checkpoint did not advance across restart
        var reloadedReplicator = new ColumnarLedgerReplicator(adapter, reader, cpPath, batchSize: 200);
        Assert.Null(reloadedReplicator.Checkpoint);

        // Retry with the reloaded replicator succeeds across all 3 chunks and advances checkpoint
        failSecondChunk = false;
        int written = await reloadedReplicator.ReplicateBatchAsync();
        Assert.Equal(105, written);
        Assert.NotNull(reloadedReplicator.Checkpoint);
    }

    // Note: Live ClickHouse RetentionDays=0 REMOVE TTL integration test is in ClickHouseLiveIntegrationTests.RetentionDaysZero_RemovesExistingTtl_AndReinitializesIdempotently.

    [Fact]
    public async Task TC_STOR_010_TenantClickHouse_RetentionDaysZero_AppliesNoTtl_PerTenantTable()
    {
        var executedSql = new ConcurrentQueue<string>();
        var handler = new DelegateHttpHandler(async (req, ct) =>
        {
            string body = req.Content != null ? await req.Content.ReadAsStringAsync(ct) : string.Empty;
            executedSql.Enqueue(body);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
        });

        var tenantCh = new TenantClickHouse(new ClickHouseSinkOptions
        {
            EndpointUri = "http://localhost:8123",
            Database = "tum_siem_qa",
            TableName = "tum_security_logs",
            RetentionDays = 0,
            AutoCreateSchema = true,
            CustomHttpMessageHandler = handler
        }, NullLoggerFactory.Instance);

        var alpha = tenantCh.For("alpha");
        var beta = tenantCh.For("beta");

        await alpha.InitializeAsync();
        await beta.InitializeAsync();

        var sqlList = executedSql.ToArray();
        Assert.Contains(sqlList, s => s.StartsWith("CREATE TABLE", StringComparison.OrdinalIgnoreCase) && s.Contains("tum_security_logs_t_alpha", StringComparison.Ordinal) && !s.Contains("TTL ", StringComparison.Ordinal));
        Assert.Contains(sqlList, s => s.StartsWith("CREATE TABLE", StringComparison.OrdinalIgnoreCase) && s.Contains("tum_security_logs_t_beta", StringComparison.Ordinal) && !s.Contains("TTL ", StringComparison.Ordinal));
        Assert.Contains(sqlList, s => s.Contains("tum_security_logs_t_alpha", StringComparison.Ordinal) && s.Contains("REMOVE TTL", StringComparison.Ordinal));
        Assert.Contains(sqlList, s => s.Contains("tum_security_logs_t_beta", StringComparison.Ordinal) && s.Contains("REMOVE TTL", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TC_STOR_011_ClickHouse_ConcurrentQueryCoalescing_Caller1Cancel_DoesNotAbortCaller2()
    {
        var firstRequestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int httpCalls = 0;

        var handler = new DelegateHttpHandler(async (req, ct) =>
        {
            int call = Interlocked.Increment(ref httpCalls);
            string sql = req.Content != null ? await req.Content.ReadAsStringAsync(ct) : string.Empty;
            if (call == 1)
            {
                firstRequestStarted.TrySetResult();
                await releaseGate.Task.WaitAsync(ct);
            }

            string responseBody = sql.Contains("count()", StringComparison.OrdinalIgnoreCase)
                ? "1\n"
                : "{\"log_id\":\"q1\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"event_name\":\"AUTH.OK\",\"category\":\"AuditTrail\",\"client_ip\":\"10.0.0.1\",\"payload_sanitized\":\"ok\",\"tamper_proof_hash\":\"abc\",\"user_id\":null,\"source_host\":null,\"request_path\":null,\"http_method\":null,\"status_code\":200,\"risk_score\":0,\"risk_level\":\"Low\"}\n";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(responseBody) };
        });

        using var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = "http://localhost:8123",
            Database = "tum_siem_qa",
            TableName = "tum_security_logs",
            AutoCreateSchema = false,
            CustomHttpMessageHandler = handler
        });

        var req = new EventQueryRequest
        {
            Query = "event:AUTH.*",
            FromUtc = DateTimeOffset.UnixEpoch,
            ToUtc = DateTimeOffset.UnixEpoch.AddDays(1),
            Limit = 10
        };

        using var cts1 = new CancellationTokenSource();
        var task1 = adapter.QueryAsync(req, cts1.Token);
        var task2 = adapter.QueryAsync(req, CancellationToken.None);

        await firstRequestStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cts1.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task1.WaitAsync(TimeSpan.FromSeconds(5)));

        releaseGate.SetResult();
        var result2 = await task2.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, result2.TotalMatched);
        Assert.Single(result2.Items);
        Assert.Equal("q1", result2.Items[0].LogId);
        Assert.Equal(2, httpCalls);
    }

    [Fact]
    public async Task TC_STOR_012_ClickHouseOtTelemetryStore_PerTenantQueueCap_DropsExcessWithoutAffectingOtherTenants()
    {
        var tenantBInserts = new ConcurrentQueue<string>();
        var handler = new DelegateHttpHandler(async (req, ct) =>
        {
            string query = Uri.UnescapeDataString(req.RequestUri?.Query ?? string.Empty);
            string body = req.Content != null ? await req.Content.ReadAsStringAsync(ct) : string.Empty;
            if (query.Contains("_t_tenant_b", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("_t_tenant_b", StringComparison.OrdinalIgnoreCase))
            {
                if (query.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase))
                {
                    tenantBInserts.Enqueue(body);
                }
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
            }

            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });

        using var ch = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = "http://localhost:8123",
            Database = "tum_siem_qa",
            TableName = "tum_security_logs",
            AutoCreateSchema = true,
            CustomHttpMessageHandler = handler
        });

        var tenantCtx = new MutableTenantContext();
        using var store = new ClickHouseOtTelemetryStore(ch, NullLogger<ClickHouseOtTelemetryStore>.Instance, tenantCtx);

        // tenant-a has 10,000 samples queued via TryAppend and parked in _ready on 503
        tenantCtx.TenantId = "tenant-a";
        for (int i = 0; i < 10_000; i++)
        {
            Assert.True(store.TryAppend(MakeEntry("OT.METRIC", i)));
        }
        await store.FlushOnceAsync(new List<TumLogEntry>(), CancellationToken.None);

        // Passing 5,000 more tenant-a samples as pending hits EnsureTenantTableAsync -> TrimWaiting and drops 5,000
        var extraBatch = Enumerable.Range(0, 5000).Select(i => MakeEntry("OT.METRIC.EXTRA", i)).ToList();
        foreach (var extra in extraBatch)
        {
            Assert.True(store.TryAppend(extra));
        }
        await store.FlushOnceAsync(extraBatch, CancellationToken.None);

        Assert.Equal(5000, store.DroppedSamples);

        // tenant-b can enqueue AND flush its rows to its tenant table while tenant-a remains blocked
        tenantCtx.TenantId = "tenant-b";
        for (int i = 0; i < 100; i++)
        {
            Assert.True(store.TryAppend(MakeEntry("OT.METRIC.B", i)));
        }
        await store.FlushOnceAsync(new List<TumLogEntry>(), CancellationToken.None);
        await store.FlushOnceAsync(new List<TumLogEntry>(), CancellationToken.None);
        Assert.Single(tenantBInserts);
        Assert.Equal(100, tenantBInserts.First().Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
    }

    [Fact]
    public async Task TC_STOR_013_DuckDbSinkAdapter_ConcurrentFlush_EscapesSpecialCharactersCleanly()
    {
        string dir = CreateTempDir("stor013");
        string dbPath = Path.Combine(dir, "qa_concurrent.duckdb");

        using var adapter = new DuckDbSinkAdapter(new DuckDbSinkOptions
        {
            DatabasePath = dbPath,
            TableName = "edge_logs",
            AutoCreateSchema = true
        });

        await adapter.InitializeAsync();

        var tasks = Enumerable.Range(0, 4).Select(t => Task.Run(async () =>
        {
            var batch = new[]
            {
                new TumLogEntry
                {
                    LogId = $"duck-{t}-1",
                    EventName = "SQL.ESCAPE",
                    Category = LogCategory.AuditTrail,
                    ClientIp = "10.0.0.1",
                    PayloadSanitized = "O'Reilly \\ path \\0 nul 日本語",
                    TamperProofHash = $"hash-{t}-1"
                }
            };
            await adapter.IngestBatchAsync(batch);
        })).ToArray();

        await Task.WhenAll(tasks);

        using var conn = new DuckDB.NET.Data.DuckDBConnection($"Data Source={dbPath}");
        await conn.OpenAsync();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT log_id, payload_sanitized FROM edge_logs ORDER BY log_id";
        using var reader = await cmd.ExecuteReaderAsync();
        var rows = new List<(string LogId, string Payload)>();
        while (await reader.ReadAsync())
        {
            rows.Add((reader.GetString(0), reader.GetString(1)));
        }

        Assert.Equal(4, rows.Count);
        foreach (var (_, payload) in rows)
        {
            Assert.Equal("O'Reilly \\ path \\0 nul 日本語", payload);
        }
    }

    // =========================================================================
    // Bucket C: Ingestion Pipeline, Syslog (UDP/TCP/mTLS/CRL) & Decoders
    // =========================================================================

    private sealed class TestCa : IDisposable
    {
        private readonly RSA _key;
        public X509Certificate2 Certificate { get; }

        public TestCa(string cn)
        {
            _key = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", _key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            Certificate = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        }

        public X509Certificate2 Issue(string cn, bool clientAuthEku = true)
        {
            using var key = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (clientAuthEku)
            {
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            }
            using var cert = req.Create(Certificate, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), RandomNumberGenerator.GetBytes(12));
            using var withKey = cert.CopyWithPrivateKey(key);
            // Round-trip through PFX: Windows SChannel can't use the ephemeral key CopyWithPrivateKey leaves, so a client
            // certificate built that way fails the handshake with "credentials supplied to the package were not recognized".
            return new X509Certificate2(withKey.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
        }

        public byte[] BuildExpiredCrl()
        {
            var builder = new CertificateRevocationListBuilder();
            return builder.Build(
                Certificate,
                BigInteger.One,
                nextUpdate: DateTimeOffset.UtcNow.AddMinutes(-5),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1,
                thisUpdate: DateTimeOffset.UtcNow.AddHours(-1));
        }

        public void Dispose()
        {
            Certificate.Dispose();
            _key.Dispose();
        }
    }

    private sealed class NoopIngestPipeline : IEventIngestionPipeline
    {
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => Task.FromResult(new IngestLogResponse { LogId = entry.LogId });
    }

    private static (SyslogListenerService Service, ServiceProvider Provider) CreateSyslogListener(SyslogListenerOptions options)
    {
        var services = new ServiceCollection();
        services.AddScoped<IEventIngestionPipeline, NoopIngestPipeline>();
        var provider = services.BuildServiceProvider();
        var service = new SyslogListenerService(
            Options.Create(options),
            provider.GetRequiredService<IServiceScopeFactory>(),
            LogDecoderPipeline.CreateDefault(),
            NullLogger<SyslogListenerService>.Instance);
        return (service, provider);
    }

    [Fact]
    public async Task TC_STOR_014_Syslog_Mtls_SlowLorisHandshake_TimesOutCleanlyWithoutLeakingConnections()
    {
        string dir = CreateTempDir("stor014");
        using var serverCa = new TestCa("ServerCA");
        using var serverCert = serverCa.Issue("localhost", clientAuthEku: false);
        string pfxPath = Path.Combine(dir, "server.pfx");
        File.WriteAllBytes(pfxPath, serverCert.Export(X509ContentType.Pfx, "pass"));

        var (listener, provider) = CreateSyslogListener(new SyslogListenerOptions
        {
            BindAddress = "127.0.0.1",
            UdpPort = null,
            TcpPort = null,
            TlsPort = 0,
            TlsCertificatePath = pfxPath,
            TlsCertificatePassword = "pass",
            TcpIdleTimeoutSeconds = 1
        });

        using var cts = new CancellationTokenSource();
        await listener.StartAsync(cts.Token);
        try
        {
            var tlsEp = listener.TlsEndpoint!;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(tlsEp.Address, tlsEp.Port);
            // Send 1 non-TLS byte and stall past TcpIdleTimeoutSeconds (1s)
            await tcp.GetStream().WriteAsync(new byte[] { 0x16 });

            var openDeadline = DateTime.UtcNow.AddSeconds(2);
            while (listener.OpenTcpConnections == 0 && DateTime.UtcNow < openDeadline)
            {
                await Task.Delay(10);
            }
            Assert.True(listener.OpenTcpConnections > 0, "Expected listener to track open TLS connection before timeout.");

            var closeDeadline = DateTime.UtcNow.AddSeconds(5);
            while (listener.OpenTcpConnections > 0 && DateTime.UtcNow < closeDeadline)
            {
                await Task.Delay(50);
            }

            Assert.Equal(0, listener.OpenTcpConnections);
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
            listener.Dispose();
            await provider.DisposeAsync();
        }
    }

    [Fact]
    public async Task TC_STOR_015_Syslog_Mtls_ExpiredCrl_FailsClosed_WithoutCrashingListener()
    {
        string dir = CreateTempDir("stor015");
        using var ca = new TestCa("ClientCA");
        using var serverCert = ca.Issue("localhost", clientAuthEku: false);
        using var clientCert = ca.Issue("syslog-client", clientAuthEku: true);

        string pfxPath = Path.Combine(dir, "server.pfx");
        string caPemPath = Path.Combine(dir, "ca.pem");
        string crlPath = Path.Combine(dir, "expired.crl");
        File.WriteAllBytes(pfxPath, serverCert.Export(X509ContentType.Pfx, "pass"));
        File.WriteAllText(caPemPath, ca.Certificate.ExportCertificatePem());
        File.WriteAllBytes(crlPath, ca.BuildExpiredCrl());

        var (listener, provider) = CreateSyslogListener(new SyslogListenerOptions
        {
            BindAddress = "127.0.0.1",
            UdpPort = null,
            TcpPort = null,
            TlsPort = 0,
            TlsCertificatePath = pfxPath,
            TlsCertificatePassword = "pass",
            TlsClientCaPath = caPemPath,
            TlsClientCrlPath = crlPath,
            TcpIdleTimeoutSeconds = 5
        });

        using var cts = new CancellationTokenSource();
        await listener.StartAsync(cts.Token);
        try
        {
            var tlsEp = listener.TlsEndpoint!;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(tlsEp.Address, tlsEp.Port);
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);

            const string validSyslog = "<134>1 2026-12-01T00:00:00Z host app - - - ok";
            byte[] validFrame = Encoding.ASCII.GetBytes($"{validSyslog.Length} {validSyslog}");

            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ClientCertificates = new X509CertificateCollection { clientCert },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                });
                // In TLS 1.3, send a valid frame if handshake succeeded and verify the server rejects it.
                await ssl.WriteAsync(validFrame);
                await ssl.FlushAsync();
                byte[] buf = new byte[1];
                int read = await ssl.ReadAsync(buf);
                if (read == 0)
                {
                    throw new IOException("Server closed TLS connection on expired CRL.");
                }
            });

            Assert.Equal(0, listener.IngestedMessages);

            // Now test with a current CRL using the same CA, client certificate, and syslog frame.
            string validCrlPath = Path.Combine(dir, "valid.crl");
            var validCrl = new CertificateRevocationListBuilder().Build(
                ca.Certificate,
                BigInteger.One,
                nextUpdate: DateTimeOffset.UtcNow.AddHours(1),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1,
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-5));
            File.WriteAllBytes(validCrlPath, validCrl);

            var (validListener, validProvider) = CreateSyslogListener(new SyslogListenerOptions
            {
                BindAddress = "127.0.0.1",
                UdpPort = null,
                TcpPort = null,
                TlsPort = 0,
                TlsCertificatePath = pfxPath,
                TlsCertificatePassword = "pass",
                TlsClientCaPath = caPemPath,
                TlsClientCrlPath = validCrlPath,
                TcpIdleTimeoutSeconds = 5
            });
            using var validCts = new CancellationTokenSource();
            await validListener.StartAsync(validCts.Token);
            try
            {
                var validEp = validListener.TlsEndpoint!;
                using var tcpOk = new TcpClient();
                await tcpOk.ConnectAsync(validEp.Address, validEp.Port);
                using var sslOk = new SslStream(tcpOk.GetStream(), false, (_, _, _, _) => true);
                await sslOk.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ClientCertificates = new X509CertificateCollection { clientCert },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                });
                await sslOk.WriteAsync(validFrame);
                await sslOk.FlushAsync();

                var ingestDeadline = DateTime.UtcNow.AddSeconds(3);
                while (validListener.IngestedMessages == 0 && DateTime.UtcNow < ingestDeadline)
                {
                    await Task.Delay(25);
                }
                Assert.Equal(1, validListener.IngestedMessages);
            }
            finally
            {
                await validListener.StopAsync(CancellationToken.None);
                validListener.Dispose();
                await validProvider.DisposeAsync();
            }
        }
        finally
        {
            await listener.StopAsync(CancellationToken.None);
            listener.Dispose();
            await provider.DisposeAsync();
        }
    }

    [Fact]
    public void TC_STOR_016_SyslogFrameReader_Rfc6587_EnforcesMaxMessageBytesBoundary()
    {
        const int maxBytes = 32_768;
        byte[] okPayload = Encoding.ASCII.GetBytes(new string('A', maxBytes));
        byte[] okFrame = Encoding.ASCII.GetBytes($"{maxBytes} ").Concat(okPayload).ToArray();
        var seqOk = new ReadOnlySequence<byte>(okFrame);
        Assert.Equal(SyslogFrameStatus.Complete, SyslogFrameReader.TryReadFrame(ref seqOk, maxBytes, out string? decoded));
        Assert.Equal(maxBytes, decoded!.Length);

        byte[] overPayload = Encoding.ASCII.GetBytes(new string('B', maxBytes + 1));
        byte[] overFrame = Encoding.ASCII.GetBytes($"{maxBytes + 1} ").Concat(overPayload).ToArray();
        var seqOver = new ReadOnlySequence<byte>(overFrame);
        Assert.Equal(SyslogFrameStatus.Invalid, SyslogFrameReader.TryReadFrame(ref seqOver, maxBytes, out _));
    }

    [Fact]
    public async Task TC_STOR_017_DecoderCaps_And_DecodersController_Rbac()
    {
        // Unit check: LogDecoderPipeline (32 KiB) & OtProtocolLogDecoder (8 KiB)
        var pipeline = LogDecoderPipeline.CreateDefault();
        string oversized32k = new string('X', LogDecoderPipeline.MaxRawLogLength + 1);
        var decoded = pipeline.Decode(oversized32k);
        Assert.NotNull(decoded);
        Assert.Equal("Oversized", decoded.Format);
        Assert.Equal(oversized32k[..LogDecoderPipeline.MaxRawLogLength], decoded.RawLog);
        Assert.Equal(oversized32k[..LogDecoderPipeline.MaxRawLogLength], decoded.Message);

        var otDecoder = new OtProtocolLogDecoder();
        const string otPrefix = "{\"ts\":\"2026-12-02T10:00:00.120Z\",\"ot_protocol\":\"modbus\",\"device_id\":\"plc-07\",\"facility_zone\":\"zone-a\",\"metric_name\":\"temp_c\",\"metric_value\":4.2,\"note\":\"";
        const string otSuffix = "\"}";
        string exactPad = new string('9', OtProtocolLogDecoder.MaxRawLogLength - otPrefix.Length - otSuffix.Length);
        string exactOt = otPrefix + exactPad + otSuffix;
        Assert.Equal(OtProtocolLogDecoder.MaxRawLogLength, exactOt.Length);
        Assert.True(otDecoder.TryDecode(exactOt, out _));

        string oversizedOt = otPrefix + exactPad + "9" + otSuffix;
        Assert.Equal(OtProtocolLogDecoder.MaxRawLogLength + 1, oversizedOt.Length);
        Assert.False(otDecoder.TryDecode(oversizedOt, out _));

        // RBAC check on DecodersController
        string dir = CreateTempDir("stor017");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                // Unauthenticated -> 401
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/decoders")).StatusCode);

                // Auditor lacks LogsIngest -> 403 on /api/decoders/ingest
                await LoginAsAsync(client, "auditor", "QaAuditor!2026");
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest { RawLog = "test" })).StatusCode);

                // Analyst (has DecodersRead) -> 200 on GET/parse
                await LoginAsAsync(client, "analyst", "QaAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/decoders")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest { RawLog = "<134>1 2026-12-01T00:00:00Z host app - - - ok" })).StatusCode);

                // Admin (has LogsIngest) -> 200 on /api/decoders/ingest
                await LoginAsAsync(client, "admin", "QaAdmin!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest { RawLog = "<134>1 2026-12-01T00:00:00Z host app - - - ok" })).StatusCode);
            }
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task TC_STOR_018_TumRingBufferIngestor_DropOnOverflow_Vs_BackpressureMode()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var consumerParked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // Mode 1: DropOnOverflow = true
        await using (var dropIngestor = new TumRingBufferIngestor(
            new TumRingBufferOptions { Capacity = 100, BatchSize = 10, FlushIntervalMs = 50, DropOnOverflow = true },
            async (_, ct) =>
            {
                consumerParked.TrySetResult();
                await gate.Task.WaitAsync(ct);
            }))
        {
            try
            {
                // Park the consumer on one entry before filling. Otherwise a consumer thread that starts late takes a
                // batch after the fill, frees slots, and the overflow enqueue below succeeds.
                Assert.True(dropIngestor.TryEnqueue(MakeEntry("DROP.PARK", -1)));
                await consumerParked.Task.WaitAsync(TimeSpan.FromSeconds(10));

                for (int i = 0; i < 150; i++)
                {
                    dropIngestor.TryEnqueue(MakeEntry($"DROP.{i}", i));
                }

                using var dropCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                bool enqueued = await dropIngestor.EnqueueAsync(MakeEntry("DROP.ENQUEUE", 999), dropCts.Token);
                Assert.False(enqueued);
                Assert.False(dropCts.IsCancellationRequested);

                var stats = dropIngestor.GetStats();
                Assert.True(stats.TotalDropped >= 40, $"Expected dropped entries >= 40, got {stats.TotalDropped}");
            }
            finally
            {
                gate.TrySetResult(); // release the consumer even when an assert fails, so the failure is reported, not hung
            }
        }

        // Mode 2: DropOnOverflow = false blocks EnqueueAsync until cancelled when full
        var blockGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var bpIngestor = new TumRingBufferIngestor(
            new TumRingBufferOptions { Capacity = 10, BatchSize = 5, FlushIntervalMs = 50, DropOnOverflow = false },
            async (_, ct) => await blockGate.Task.WaitAsync(ct));

        // Fill capacity + in-flight consumer batch
        using var fillCts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        bool hitBackpressure = false;
        try
        {
            for (int i = 0; i < 100; i++)
            {
                await bpIngestor.EnqueueAsync(MakeEntry($"BP.{i}", i), fillCts.Token);
            }
        }
        catch (OperationCanceledException)
        {
            hitBackpressure = true;
        }
        finally
        {
            blockGate.TrySetResult();
        }

        Assert.True(hitBackpressure, "Expected EnqueueAsync to block on full channel when DropOnOverflow = false.");
    }

    [Fact]
    public async Task TC_STOR_019_LogsController_Options_And_AgentIngestController_AuthBoundaries()
    {
        // Test LogsController MaxIngestBatchSize & DefaultLogQueryWindowHours
        string dir = CreateTempDir("stor019");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir, new Dictionary<string, string?>
            {
                ["Siem:MaxIngestBatchSize"] = "5",
                ["Siem:DefaultLogQueryWindowHours"] = "6"
            });
            app = startedApp;
            using (client)
            {
                // AgentIngestController without/invalid X-Agent-Token -> 401
                var noTokenResp = await client.PostAsJsonAsync("/api/agents/nonexistent-agent/events", new AgentEventBatchRequest
                {
                    Events = new[] { new AgentSubmittedEventDto { EventName = "TEST", Message = "hi" } }
                });
                Assert.Equal(HttpStatusCode.Unauthorized, noTokenResp.StatusCode);

                await LoginAsAsync(client, "admin", "QaAdmin!2026");

                // Batch of 6 (> MaxIngestBatchSize=5) -> 400 Bad Request
                var overBatch = Enumerable.Range(0, 6).Select(i => MakeEntry($"LIM.{i}", i)).ToList();
                var batchResp = await client.PostAsJsonAsync("/api/logs/ingest/batch", overBatch);
                Assert.Equal(HttpStatusCode.BadRequest, batchResp.StatusCode);

                // Seed one entry outside the 6h window (-7h) and one inside (-1h)
                var oldEntry = MakeEntry("WINDOW.OLD", 1, DateTimeOffset.UtcNow.AddHours(-7));
                var recentEntry = MakeEntry("WINDOW.RECENT", 2, DateTimeOffset.UtcNow.AddHours(-1));
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/logs/ingest/batch", new[] { oldEntry, recentEntry })).StatusCode);

                // Default query window uses configured 6h when time bounds are omitted
                var queryResp = await client.GetAsync("/api/logs/query?query=*");
                Assert.Equal(HttpStatusCode.OK, queryResp.StatusCode);
                string queryJson = await queryResp.Content.ReadAsStringAsync();
                Assert.Contains("WINDOW.RECENT", queryJson, StringComparison.Ordinal);
                Assert.DoesNotContain("WINDOW.OLD", queryJson, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
        }
    }

    // =========================================================================
    // Bucket D: Agent Telemetry, FIM, eBPF Kernel Probes & Tenancy
    // =========================================================================

    [Fact]
    public void TC_STOR_020_KernelProbeScripts_FileLineParser_HandlesRenameUnderKernelDrop()
    {
        var parser = new KernelProbeScripts.FileLineParser();

        // tid=101 emits R, its N is dropped by kernel
        Assert.Null(parser.Parse("R\t1000\t0\t101\tmv\t/tmp/a"));
        // tid=102 emits R and N -> emits RenameAt /tmp/b -> /tmp/b.locked
        Assert.Null(parser.Parse("R\t1001\t0\t102\tmv\t/tmp/b"));
        var ev = parser.Parse("N\t1001\t0\t102\tmv\t/tmp/b.locked");

        Assert.NotNull(ev);
        Assert.Equal(EbpfFileSyscall.RenameAt, ev!.Syscall);
        Assert.Equal("/tmp/b", ev.FilePath);
        Assert.Equal("/tmp/b.locked", ev.NewFilePath);

        // Orphaned R flood (>4096) clears stale halves without unbounded growth
        for (int tid = 1000; tid < 5200; tid++)
        {
            Assert.Null(parser.Parse($"R\t{tid}\t0\t{tid}\tmv\t/tmp/orphan_{tid}"));
        }
    }

    [Fact]
    public async Task TC_STOR_021_EbpfPacketSniffer_RingBufferRejected_CountsRefusedEnqueues()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var ring = new TumRingBufferIngestor(
            new TumRingBufferOptions { Capacity = 1, BatchSize = 1, FlushIntervalMs = 500, DropOnOverflow = true },
            async (_, ct) => await gate.Task.WaitAsync(ct));

        var sniffer = new EbpfPacketSniffer(new EbpfSnifferOptions(), ring);

        // Construct Ethernet (14) + IPv4 (20) + TCP SYN (20)
        byte[] pkt = new byte[54];
        pkt[12] = 0x08; pkt[13] = 0x00; // IPv4
        pkt[14] = 0x45; // IHL=5
        pkt[23] = 6; // TCP
        Buffer.BlockCopy(new byte[] { 192, 168, 1, 50 }, 0, pkt, 26, 4);
        Buffer.BlockCopy(new byte[] { 10, 0, 0, 1 }, 0, pkt, 30, 4);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(34, 2), 40000);
        pkt[47] = 0x02; // SYN

        for (int port = 1; port <= 50; port++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(36, 2), (ushort)port);
            sniffer.IngestPacket(pkt, DateTime.UtcNow, streamEveryPacket: true);
        }

        var stats = sniffer.GetStatistics();
        Assert.Equal(50, stats.TotalPacketsCaptured);
        Assert.True(stats.RingBufferRejected > 0, "Expected RingBufferRejected > 0 when ring buffer is saturated.");
        gate.TrySetResult();
    }

    [Fact]
    public async Task TC_STOR_022_FileTracing_Fim_And_EndpointDepth_Controllers_EnforceRbac()
    {
        string dir = CreateTempDir("stor022");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                // Unauthenticated -> 401
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/fim/summary")).StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/ebpf/files/status")).StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/agents/ai-runtimes")).StatusCode);

                // Analyst (has AgentsRead, lacks AgentsManage) -> 200 on GET, 403 on POST baseline/event/groups
                await LoginAsAsync(client, "analyst", "QaAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/fim/summary")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/ebpf/files/status")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/agents/ai-runtimes")).StatusCode);

                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/event", new EbpfFileTraceRaw { FilePath = "/etc/passwd" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/baseline", new RegisterBaselineRequest { FilePath = "/bin/ls", ExpectedSha256 = new string('a', 64) })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/agent-groups", new { Name = "qa-group" })).StatusCode);
            }
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
        }
    }

    [Fact]
    public void TC_STOR_023_AgentOptions_RejectsCleartextNonLoopbackServerUrl()
    {
        var opts = new AgentOptions
        {
            ServerUrl = "http://siem.example.com:5000",
            AgentId = "agent-01",
            AgentToken = "tok-01",
            AllowInsecureTransport = false
        };

        var errors = opts.Validate(requireServerCredentials: true);
        Assert.Contains(errors, e => e.Contains("https://", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task TC_STOR_024_SiemServerClient_RetryExhaustion_AttemptsInitialPlusMaxRetries()
    {
        int attempts = 0;
        var handler = new DelegateHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref attempts);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        });

        var opts = new AgentOptions
        {
            ServerUrl = "https://siem.example.local",
            AgentId = "agent-retry",
            AgentToken = "secret-token",
            MaxRetryAttempts = 3
        };

        using var client = new SiemServerClient(opts, handler, initialBackoff: TimeSpan.FromMilliseconds(1));
        var result = await client.SendEventsAsync(new[] { new AgentEventDto { EventName = "RETRY.EVT", Message = "retry" } });

        Assert.False(result.Success);
        Assert.Equal(503, result.StatusCode);
        Assert.Equal(4, attempts); // 1 initial + 3 retries
    }

    [Fact]
    public void TC_STOR_025_FileIntegrityMonitor_SkipsOversizedFile_WithoutOom()
    {
        string dir = CreateTempDir("stor025");
        string normalFile = Path.Combine(dir, "normal.conf");
        string hugeFile = Path.Combine(dir, "huge.bin");
        File.WriteAllText(normalFile, "ok");
        using (var fs = File.Create(hugeFile))
        {
            fs.SetLength(2048); // > 1024 byte limit
        }

        using var fim = new FileIntegrityMonitor(new[] { dir }, maxFileSizeBytes: 1024);
        fim.BuildBaseline();

        Assert.Equal(1, fim.BaselineFileCount);
        Assert.True(fim.TryGetBaseline(normalFile, out _));
        Assert.False(fim.TryGetBaseline(hugeFile, out _));
    }

    [Fact]
    public void TC_STOR_026_LogFileTailer_DetectsTruncationAndRotation_WithoutLosingLines()
    {
        string dir = CreateTempDir("stor026");
        string logPath = Path.Combine(dir, "app.log");
        File.WriteAllText(logPath, "line-1\nline-2\n");

        var tailer = new LogFileTailer(new[] { logPath });
        var first = tailer.PollNewLines();
        Assert.Equal(2, first.Count);
        Assert.True(tailer.GetTrackedOffset(logPath) > 0);

        // Truncate and write shorter new content
        File.WriteAllText(logPath, "new-1\n");
        var afterTruncate = tailer.PollNewLines();
        Assert.Single(afterTruncate);
        Assert.Equal("new-1", afterTruncate[0].Line);

        // Rotate: move app.log -> app.log.1 and create fresh app.log with different prefix
        File.Move(logPath, Path.Combine(dir, "app.log.1"));
        File.WriteAllText(logPath, "rotated-1\nrotated-2\n");
        var afterRotate = tailer.PollNewLines();
        Assert.Equal(2, afterRotate.Count);
        Assert.Equal(ExpectedRotatedLines, afterRotate.Select(l => l.Line).ToArray());
    }

    [Fact]
    public async Task TC_STOR_SecurityHardening_ReplicatorBatchCap_DuckDbTruncate_And_OutboundLeakDetector()
    {
        string dir = CreateTempDir("qa_sec_");
        using var duck = new DuckDbSinkAdapter(new DuckDbSinkOptions { DatabasePath = Path.Combine(dir, "qa_sec.duckdb") });
        await duck.InitializeAsync();
        int inserted = await duck.IngestBatchAsync(new[] { MakeEntry("SEC.TRUNCATE.TEST", 1) });
        Assert.Equal(1, inserted);
        await duck.TruncateAsync();

        var reader = new LedgerFileReader(dir);
        var replicator = new ColumnarLedgerReplicator(duck, reader, Path.Combine(dir, "ckpt.json"), batchSize: 500_000);
        Assert.Equal(ColumnarLedgerReplicator.MaxBatchSize, replicator.BatchSize);

        var detector = new OutboundLeakDetector();
        var (sanitized, leaks) = detector.InspectAndSanitizeOutbound(
            "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----\nORA-00942: table or view does not exist\nTraceback (most recent call last):",
            500);
        Assert.DoesNotContain("-----BEGIN RSA PRIVATE KEY-----", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("ORA-00942", sanitized, StringComparison.Ordinal);
        Assert.True(leaks.Count >= 3);
    }

    [Tum.Trust.Security.Tests.LiveEbpfFact]
    public Task TC_STOR_EBPF_LiveKernelProbeHost_RequiresLinuxBpftrace()
    {
        Assert.True(OperatingSystem.IsLinux());
        return Task.CompletedTask;
    }
}
