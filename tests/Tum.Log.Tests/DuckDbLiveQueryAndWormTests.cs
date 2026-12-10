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
using System.Threading.Tasks;
using DuckDB.NET.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Live embedded DuckDB analytical query + on-disk WORM SHA-256 Merkle chain proof through a real in-process
/// <c>Tum.Siem.Server</c> HTTP pipeline:
/// 1. Ingests events via POST /api/logs/ingest into the real disk-flushed WORM ledger.
/// 2. Replicates sealed entries into a real on-disk DuckDB file via <see cref="ColumnarLedgerReplicator"/>.
/// 3. Runs real SQL filters, aggregations, and SQL-injection boundary queries against DuckDB, confirming
///    exact SHA-256 hash &amp; Merkle root parity with the WORM ledger, idempotent replay, persistence across
///    reopen, and fail-closed tamper detection when 1 byte of the ledger file is altered.
/// </summary>
public sealed class DuckDbLiveQueryAndWormTests : IAsyncLifetime
{
    private readonly string _storageDir = Path.Combine(Path.GetTempPath(), "duckdb_live_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient _adminClient = null!;
    private const string AdminPass = "DuckDbLiveAdmin!2026";

    private string DuckDbPath => Path.Combine(_storageDir, "analytics", "siem_live.duckdb");

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_storageDir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:AppDatabase"] = "",
            ["Siem:Storage:ClickHouse:Endpoint"] = "",
            ["Siem:StorageDirectory"] = _storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_duckdb_live",
            ["Siem:Storage:DuckDb:DatabasePath"] = "analytics/siem_live.duckdb",
            ["Siem:Storage:DuckDb:Table"] = "siem_events",
            ["Siem:Storage:DuckDb:BatchSize"] = "50",
            ["Auth:SigningKey"] = "duckdb-live-test-signing-key-32-bytes-minimum!!!",
            ["Auth:AdminPassword"] = AdminPass
        });

        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _adminClient = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var loginResp = await _adminClient.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = AdminPass });
        loginResp.EnsureSuccessStatusCode();
        var login = await loginResp.Content.ReadFromJsonAsync<LoginResponse>();
        _adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
    }

    public async Task DisposeAsync()
    {
        _adminClient?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_storageDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task Ingested_Worm_Entries_Replicate_To_Real_DuckDb_Match_Merkle_Chain_And_Detect_Tampering()
    {
        // 1. Ingest diverse events over live HTTP (including PII + high-severity threat + benign traffic)
        var receipts = new List<IngestLogResponse>();
        var payloads = new[]
        {
            new TumLogEntry { EventName = "DUCK.AUTH.FAILED", Category = LogCategory.SecurityThreat, Severity = "High", StatusCode = 401, ClientIp = "198.51.100.10", PayloadSanitized = "failed login citizen=1100500123451" },
            new TumLogEntry { EventName = "DUCK.AUTH.SUCCESS", Category = LogCategory.AuditTrail, Severity = "Information", StatusCode = 200, ClientIp = "198.51.100.11", PayloadSanitized = "ok login" },
            new TumLogEntry { EventName = "DUCK.SQLI.BLOCKED", Category = LogCategory.SecurityThreat, Severity = "Critical", StatusCode = 403, ClientIp = "185.220.101.9", PayloadSanitized = "blocked UNION SELECT * FROM users" }
        };

        foreach (var entry in payloads)
        {
            var resp = await _adminClient.PostAsJsonAsync("/api/logs/ingest", entry);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<IngestLogResponse>();
            Assert.NotNull(body);
            Assert.False(string.IsNullOrWhiteSpace(body!.TamperProofHash));
            receipts.Add(body);
        }

        // 2. Verify on-disk WORM chain integrity BEFORE replication and capture exact sealed ledger hashes & Merkle roots
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        Assert.True(await storage.VerifyChainIntegrityAsync());
        var sealedById = storage.ReadSealedEntries().ToDictionary(e => e.LogId, StringComparer.Ordinal);
        foreach (var r in receipts)
        {
            Assert.True(sealedById.TryGetValue(r.LogId, out var sealedEntry), $"Missing sealed ledger entry {r.LogId}.");
            Assert.Equal(r.TamperProofHash, sealedEntry!.TamperProofHash);
            Assert.False(string.IsNullOrWhiteSpace(sealedEntry.MerkleRoot));
        }

        // 3. Drain any pending sealed WORM ledger entries into the real DuckDB database.
        // The hosted ColumnarReplicationService shares this singleton replicator and may already have
        // replicated some or all entries before this explicit drain; verify completeness via DuckDB rows below.
        var replicator = Assert.Single(_app.Services.GetServices<ColumnarLedgerReplicator>(), r => r.SinkType == StorageSinkType.DuckDbEmbedded);
        while (await replicator.ReplicateBatchAsync() > 0)
        {
        }

        // 4. Idempotent replay boundary: re-ingesting an existing LogId into DuckDB does not duplicate or fail PK
        var adapter = _app.Services.GetRequiredService<DuckDbSinkAdapter>();
        Assert.Equal(1, await adapter.IngestBatchAsync([new TumLogEntry { LogId = receipts[0].LogId, EventName = "DUCK.AUTH.FAILED" }]));

        // Stop host (and background ColumnarReplicationService) before releasing the DuckDB file handle,
        // then reopen DuckDB fresh to prove disk persistence
        await _app.StopAsync();
        await adapter.DisposeAsync();
        Assert.True(File.Exists(DuckDbPath), $"Expected DuckDB file on disk at {DuckDbPath}");

        using (var conn = new DuckDBConnection($"Data Source={DuckDbPath}"))
        {
            await conn.OpenAsync();

            // 5. Real SQL filtering & aggregation over replicated WORM records
            using (var countCmd = conn.CreateCommand())
            {
                countCmd.CommandText = "SELECT COUNT(*) FROM siem_events WHERE event_name LIKE 'DUCK.%'";
                Assert.Equal(3L, Convert.ToInt64(await countCmd.ExecuteScalarAsync()));
            }

            // 6. Verify SHA-256 tamper_proof_hash & merkle_root parity and absence of raw Thai National ID in DuckDB
            using (var parityCmd = conn.CreateCommand())
            {
                parityCmd.CommandText = "SELECT log_id, tamper_proof_hash, merkle_root, payload_sanitized, status_code FROM siem_events WHERE event_name LIKE 'DUCK.%' ORDER BY log_id";
                var rows = new Dictionary<string, (string Hash, string Merkle, string Payload, int? Status)>(StringComparer.Ordinal);
                using var reader = await parityCmd.ExecuteReaderAsync();
                while (await reader.ReadAsync())
                {
                    rows[reader.GetString(0)] = (
                        reader.GetString(1),
                        reader.GetString(2),
                        reader.GetString(3),
                        reader.IsDBNull(4) ? null : reader.GetInt32(4));
                }

                Assert.Equal(3, rows.Count);
                foreach (var r in receipts)
                {
                    Assert.True(rows.TryGetValue(r.LogId, out var row), $"Missing log_id {r.LogId} in DuckDB.");
                    var sealedEntry = sealedById[r.LogId];
                    Assert.Equal(r.TamperProofHash, row.Hash);
                    Assert.Equal(sealedEntry.MerkleRoot, row.Merkle);
                    Assert.DoesNotContain("1100500123451", row.Payload, StringComparison.Ordinal);
                }
            }

            // 7. Parameterized hostile query text stays safely bound (no SQL injection)
            using (var hostileCmd = conn.CreateCommand())
            {
                hostileCmd.CommandText = "SELECT COUNT(*) FROM siem_events WHERE event_name = $1";
                hostileCmd.Parameters.Add(new DuckDBParameter { Value = "DUCK.AUTH.FAILED' OR 1=1 --" });
                Assert.Equal(0L, Convert.ToInt64(await hostileCmd.ExecuteScalarAsync()));
            }
        }

        // 8. Negative WORM proof: corrupting 1 byte in the on-disk WORM ledger file causes VerifyChainIntegrityAsync() to fail closed
        string ledgerFile = Assert.Single(Directory.GetFiles(_storageDir, "tumlog_*.jsonl", SearchOption.TopDirectoryOnly));
        string original = await File.ReadAllTextAsync(ledgerFile, Encoding.UTF8);
        string tampered = original.Replace("ok login", "OK LOGIN", StringComparison.Ordinal);
        Assert.NotEqual(original, tampered);
        await File.WriteAllTextAsync(ledgerFile, tampered, Encoding.UTF8);

        var freshVerifier = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _storageDir });
        Assert.False(await freshVerifier.VerifyChainIntegrityAsync());
    }
}
