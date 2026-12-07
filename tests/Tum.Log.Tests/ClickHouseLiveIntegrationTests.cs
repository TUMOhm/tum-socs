// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The ClickHouse write/query path against a real server (CI job "ClickHouse Integration").
/// Set TUM_TEST_CLICKHOUSE_ENDPOINT (e.g. http://localhost:8123) to run; without it each test returns immediately,
/// so the regular suite stays self-contained. Every test uses its own table and drops it afterwards.
/// </summary>
[Trait("Category", "ClickHouseIntegration")]
public sealed class ClickHouseLiveIntegrationTests : IAsyncLifetime
{
    private static readonly string? Endpoint = Environment.GetEnvironmentVariable("TUM_TEST_CLICKHOUSE_ENDPOINT");
    private static readonly string[] ExpectedLoginIds = ["a1", "a2"];
    private readonly string _table = "it_logs_" + Guid.NewGuid().ToString("N")[..12];
    private readonly string _ledgerDir = Path.Combine(Path.GetTempPath(), "ch_it_" + Guid.NewGuid().ToString("N"));
    private ClickHouseSinkAdapter? _adapter;

    private static bool Enabled => !string.IsNullOrWhiteSpace(Endpoint);

    public async Task InitializeAsync()
    {
        if (!Enabled) return;
        Directory.CreateDirectory(_ledgerDir);
        _adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = Endpoint!,
            Database = "tum_siem_it",
            TableName = _table,
            AutoCreateSchema = true
        });
        await _adapter.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        if (!Enabled) return;
        using var http = new HttpClient();
        await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent($"DROP TABLE IF EXISTS tum_siem_it.{_table}", Encoding.UTF8, "text/plain"));
        _adapter?.Dispose();
        try { Directory.Delete(_ledgerDir, recursive: true); } catch { }
    }

    private static TumLogEntry Entry(string id, string eventName, int status, string ip = "198.51.100.7") => new()
    {
        LogId = id,
        EventName = eventName,
        StatusCode = status,
        ClientIp = ip,
        PayloadSanitized = $"{eventName} from {ip}",
        TimestampUtc = DateTimeOffset.UtcNow.AddSeconds(-1)
    };

    [Fact]
    public async Task Ingested_Rows_Are_Queryable_With_Pushed_Down_Filters()
    {
        if (!Enabled) return;
        var batch = new[]
        {
            Entry("a1", "IT.LOGIN.FAILED", 401),
            Entry("a2", "IT.LOGIN.SUCCESS", 200),
            Entry("a3", "IT.FILE.READ", 200)
        };
        Assert.Equal(3, await _adapter!.IngestBatchAsync(batch));

        var logins = await _adapter.QueryAsync(new EventQueryRequest { Query = "event:IT.LOGIN.*" });
        Assert.Equal(2, logins.TotalMatched);
        Assert.Equal(ExpectedLoginIds, logins.Items.Select(e => e.LogId).OrderBy(x => x));

        var unauthorized = await _adapter.QueryAsync(new EventQueryRequest { Query = "status:401" });
        Assert.Equal("a1", Assert.Single(unauthorized.Items).LogId);
    }

    [Fact]
    public async Task Replayed_Batch_Is_Deduplicated_By_FINAL()
    {
        if (!Enabled) return;
        var batch = new[] { Entry("d1", "IT.DUP", 200), Entry("d2", "IT.DUP", 200) };

        await _adapter!.IngestBatchAsync(batch);
        await _adapter.IngestBatchAsync(batch);   // replicator re-send after a crash between insert and checkpoint

        var result = await _adapter.QueryAsync(new EventQueryRequest { Query = "event:IT.DUP" });
        Assert.Equal(2, result.TotalMatched);
        Assert.Equal(2, result.Items.Count);
    }

    [Fact]
    public async Task RetentionDaysZero_RemovesExistingTtl_AndReinitializesIdempotently()
    {
        if (!Enabled) return;
        using var http = new HttpClient();
        string showSql = $"SHOW CREATE TABLE tum_siem_it.{_table}";
        string initialSchema = await (await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent(showSql, Encoding.UTF8, "text/plain"))).Content.ReadAsStringAsync();
        Assert.Contains("TTL ", initialSchema, StringComparison.Ordinal);

        using var optOutAdapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = Endpoint!,
            Database = "tum_siem_it",
            TableName = _table,
            RetentionDays = 0,
            AutoCreateSchema = true
        });
        await optOutAdapter.InitializeAsync();
        await optOutAdapter.InitializeAsync();

        string updatedSchema = await (await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent(showSql, Encoding.UTF8, "text/plain"))).Content.ReadAsStringAsync();
        Assert.DoesNotContain("TTL ", updatedSchema, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hostile_Query_Text_Is_Bound_As_A_Parameter()
    {
        if (!Enabled) return;
        await _adapter!.IngestBatchAsync(new[] { Entry("s1", "IT.SAFE", 200) });

        var result = await _adapter.QueryAsync(new EventQueryRequest { Query = "event:\"x' OR 1=1 --\"" });

        Assert.Equal(0, result.TotalMatched);   // no injection: nothing matches, and no SQL error
    }

    [Fact]
    public async Task Ledger_Replicates_End_To_End()
    {
        if (!Enabled) return;
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _ledgerDir });
        for (int i = 0; i < 5; i++)
        {
            await chain.AppendEntryAsync(Entry($"r{i}", "IT.REPLICATED", 200));
        }

        var replicator = new ColumnarLedgerReplicator(_adapter!, new LedgerFileReader(_ledgerDir),
            Path.Combine(_ledgerDir, ".replication", "it.checkpoint.json"), batchSize: 100);
        Assert.Equal(5, await replicator.ReplicateBatchAsync());
        Assert.Equal(0, await replicator.ReplicateBatchAsync());   // caught up; checkpoint advanced

        var result = await _adapter!.QueryAsync(new EventQueryRequest { Query = "event:IT.REPLICATED" });
        Assert.Equal(5, result.TotalMatched);
    }
}
